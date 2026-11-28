// Package ingest is the HTTP front door. It validates and normalises
// events, then produces them to Kafka keyed by entity.
//
// Acknowledgement contract: a 202 means every accepted event in the request
// was acknowledged by Kafka (acks=all). If the response is anything else,
// or the connection drops, the client must retry; ids are content hashes,
// so retries do not create duplicates downstream.
package ingest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/stream"
)

type Producer interface {
	ProduceSync(ctx context.Context, rs ...*kgo.Record) kgo.ProduceResults
}

type Server struct {
	Producer    Producer
	Log         *slog.Logger
	MaxBody     int64
	MaxInFlight int // concurrent produce calls before shedding with 429
	Now         func() time.Time
	sem         chan struct{}

	accepted  prometheus.Counter
	rejected  *prometheus.CounterVec
	shed      prometheus.Counter
	produceMS prometheus.Histogram
}

func New(p Producer, reg prometheus.Registerer, log *slog.Logger) *Server {
	s := &Server{Producer: p, Log: log, MaxBody: 16 << 20, MaxInFlight: 64, Now: time.Now,
		accepted: prometheus.NewCounter(prometheus.CounterOpts{Name: "ts_ingest_events_accepted_total",
			Help: "Events acknowledged by Kafka."}),
		rejected: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ts_ingest_events_rejected_total",
			Help: "Events rejected at validation."}, []string{"reason"}),
		shed: prometheus.NewCounter(prometheus.CounterOpts{Name: "ts_ingest_requests_shed_total",
			Help: "Requests refused with 429 because too many produces were in flight."}),
		produceMS: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "ts_ingest_produce_seconds",
			Help: "Time for Kafka to acknowledge a request's batch.", Buckets: prometheus.DefBuckets}),
	}
	if reg != nil {
		reg.MustRegister(s.accepted, s.rejected, s.shed, s.produceMS)
	}
	s.sem = make(chan struct{}, s.MaxInFlight)
	return s
}

type rejection struct {
	Line  int    `json:"line"`
	Error string `json:"error"`
}

type response struct {
	Accepted int         `json:"accepted"`
	Rejected []rejection `json:"rejected,omitempty"`
	IDs      []string    `json:"ids,omitempty"`
}

// ServeHTTP accepts NDJSON (one event per line) or a JSON array.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST only", http.StatusMethodNotAllowed)
		return
	}
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		s.shed.Inc()
		w.Header().Set("Retry-After", "1")
		http.Error(w, "ingest saturated, retry", http.StatusTooManyRequests)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.MaxBody))
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return
	}
	evs, rej := decode(body)
	if len(rej) > 0 {
		s.rejected.WithLabelValues("decode").Add(float64(len(rej)))
	}
	now := s.Now()
	records := make([]*kgo.Record, 0, len(evs))
	ids := make([]string, 0, len(evs))
	for i, e := range evs {
		if e == nil {
			continue
		}
		if err := e.Normalize(now); err != nil {
			rej = append(rej, rejection{Line: i + 1, Error: err.Error()})
			s.rejected.WithLabelValues("invalid").Inc()
			continue
		}
		records = append(records, &kgo.Record{Topic: stream.TopicEvents, Key: []byte(e.EntityKey()), Value: e.Marshal()})
		ids = append(ids, e.ID)
	}
	if len(records) > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		t0 := time.Now()
		res := s.Producer.ProduceSync(ctx, records...)
		cancel()
		s.produceMS.Observe(time.Since(t0).Seconds())
		if err := res.FirstErr(); err != nil {
			// Some records may have been written; the client retries the whole
			// request and content-hash ids make the repeats harmless.
			s.Log.Warn("produce failed", "err", err, "records", len(records))
			http.Error(w, "event bus unavailable, retry", http.StatusServiceUnavailable)
			return
		}
		s.accepted.Add(float64(len(records)))
	}
	w.Header().Set("Content-Type", "application/json")
	status := http.StatusAccepted
	if len(records) == 0 && len(rej) > 0 {
		status = http.StatusBadRequest
	}
	w.WriteHeader(status)
	resp := response{Accepted: len(records), Rejected: rej}
	if r.URL.Query().Get("return_ids") == "1" {
		resp.IDs = ids
	}
	_ = json.NewEncoder(w).Encode(resp)
}

// decode reads a JSON array or NDJSON. Lines that fail to parse are
// reported and become nil entries so line numbers stay aligned.
func decode(body []byte) ([]*event.Event, []rejection) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, []rejection{{Line: 0, Error: "invalid JSON array: " + err.Error()}}
		}
		out := make([]*event.Event, len(arr))
		var rej []rejection
		for i, raw := range arr {
			e, err := event.Unmarshal(raw)
			if err != nil {
				rej = append(rej, rejection{Line: i + 1, Error: err.Error()})
				continue
			}
			out[i] = e
		}
		return out, rej
	}
	var out []*event.Event
	var rej []rejection
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		b := bytes.TrimSpace(sc.Bytes())
		if len(b) == 0 {
			out = append(out, nil)
			continue
		}
		e, err := event.Unmarshal(b)
		if err != nil {
			rej = append(rej, rejection{Line: line, Error: err.Error()})
			out = append(out, nil)
			continue
		}
		out = append(out, e)
	}
	if err := sc.Err(); err != nil {
		rej = append(rej, rejection{Line: line + 1, Error: fmt.Sprint("read: ", err)})
	}
	return out, rej
}
