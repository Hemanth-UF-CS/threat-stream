package store

import (
	"context"
	"encoding/json"
	"log/slog"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/pipeline"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/stream"
)

// Sink drains Kafka topics into ClickHouse in large batches. A batch is
// committed only after ClickHouse accepted the insert; on failure it retries
// with backoff and never commits past unstored data.
type Sink struct {
	Consumer *kgo.Client
	DB       *ClickHouse
	Log      *slog.Logger
	MaxPoll  int
	rows     *prometheus.CounterVec
	insert   prometheus.Histogram
	failures prometheus.Counter
}

func NewSink(c *kgo.Client, db *ClickHouse, reg prometheus.Registerer, log *slog.Logger) *Sink {
	s := &Sink{Consumer: c, DB: db, Log: log, MaxPoll: 20_000,
		rows: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ts_sink_rows_total", Help: "Rows written to ClickHouse."},
			[]string{"table"}),
		insert: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "ts_sink_insert_seconds", Help: "ClickHouse batch insert time.",
			Buckets: prometheus.ExponentialBuckets(0.005, 2, 12)}),
		failures: prometheus.NewCounter(prometheus.CounterOpts{Name: "ts_sink_insert_failures_total", Help: "Failed inserts (retried)."}),
	}
	if reg != nil {
		reg.MustRegister(s.rows, s.insert, s.failures)
	}
	return s
}

func (s *Sink) Run(ctx context.Context) error {
	for {
		fetches := s.Consumer.PollRecords(ctx, s.MaxPoll)
		if fetches.IsClientClosed() || ctx.Err() != nil {
			return ctx.Err()
		}
		var evs []*event.Event
		var alerts []pipeline.Alert
		var recs []*kgo.Record
		fetches.EachRecord(func(r *kgo.Record) {
			recs = append(recs, r)
			switch r.Topic {
			case stream.TopicEvents:
				if e, err := event.Unmarshal(r.Value); err == nil {
					evs = append(evs, e)
				}
			case stream.TopicAlerts:
				var a pipeline.Alert
				if json.Unmarshal(r.Value, &a) == nil {
					alerts = append(alerts, a)
				}
			}
		})
		if len(recs) == 0 {
			s.Consumer.AllowRebalance()
			continue
		}
		for attempt := 0; ; attempt++ {
			t0 := time.Now()
			err := s.DB.InsertEvents(ctx, evs)
			if err == nil {
				err = s.DB.InsertAlerts(ctx, alerts)
			}
			if err == nil {
				s.insert.Observe(time.Since(t0).Seconds())
				break
			}
			s.failures.Inc()
			if ctx.Err() != nil {
				s.Consumer.AllowRebalance()
				return ctx.Err()
			}
			s.Log.Warn("insert failed, retrying", "err", err, "attempt", attempt)
			time.Sleep(min(time.Duration(attempt+1)*500*time.Millisecond, 10*time.Second))
		}
		s.rows.WithLabelValues("events").Add(float64(len(evs)))
		s.rows.WithLabelValues("alerts").Add(float64(len(alerts)))
		if err := s.Consumer.CommitRecords(ctx, recs...); err != nil {
			s.Log.Warn("commit failed; batch will be re-inserted (deduped by ReplacingMergeTree)", "err", err)
		}
		s.Consumer.AllowRebalance()
	}
}
