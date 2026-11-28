// Command bench drives the full pipeline through its public interface and
// writes a machine-generated report.
//
//  1. sends seven days of login history (baselines need it),
//  2. streams benign background plus injected attack scenarios to the
//     ingest API at a target rate, recording every acknowledged event id,
//  3. optionally runs a chaos command mid-stream (e.g. kill -9 a worker),
//  4. waits for the sink to drain, then measures throughput, detection
//     latency, scenario detection, false positives, and whether any
//     acknowledged event is missing from ClickHouse.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/gen"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/pipeline"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/store"
	tsstream "github.com/Hemanth-UF-CS/threat-stream/services/internal/stream"
	"github.com/twmb/franz-go/pkg/kgo"
)

func main() {
	ingestURL := flag.String("ingest", "http://127.0.0.1:8081/v1/events", "ingest endpoint")
	chAddr := flag.String("clickhouse", "127.0.0.1:9000", "ClickHouse native address")
	chDB := flag.String("db", "threatstream", "ClickHouse database")
	total := flag.Int("events", 1_000_000, "benign events in the stream")
	eps := flag.Int("eps", 10_000, "target events per second")
	batch := flag.Int("batch", 500, "events per HTTP request")
	conc := flag.Int("concurrency", 16, "parallel HTTP senders")
	rounds := flag.Int("rounds", 3, "times each scenario is injected")
	seed := flag.Int64("seed", 2026, "generator seed")
	chaos := flag.String("chaos", "", "shell command to run mid-stream")
	chaosAt := flag.Duration("chaos-at", 30*time.Second, "when to run -chaos")
	out := flag.String("out", "../benchmarks/results/pipeline.json", "report path")
	drain := flag.Duration("drain-timeout", 10*time.Minute, "max wait for the sink to catch up")
	brokers := flag.String("brokers", "localhost:9092", "Kafka brokers (for lag checks)")
	flag.Parse()

	ctx := context.Background()
	db, err := store.Open(ctx, *chAddr, *chDB)
	must(err)
	runStart := time.Now().UTC()

	dur := time.Duration(float64(*total) / float64(*eps) * float64(time.Second))
	org := gen.NewOrg(*seed, 5000, 2000, time.Now().UTC().Add(5*time.Second))
	history := org.History(7)
	benign := org.Stream(*total, dur)
	attacks, plan := org.Inject(*rounds, dur)
	stream := append(benign, attacks...)
	sort.SliceStable(stream, func(i, j int) bool { return stream[i].Time.Before(stream[j].Time) })
	fmt.Printf("history %d, stream %d (benign %d + attack %d), target %d eps over %s\n",
		len(history), len(stream), len(benign), len(attacks), *eps, dur.Round(time.Second))

	s := &sender{url: *ingestURL, client: &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 64}}}
	s.sendAll(history, *batch, *conc, 0)
	fmt.Printf("history sent: %d acked; waiting for detectors to catch up\n", len(s.acked))
	waitLag(ctx, *brokers, "ts-detector", 5*time.Minute)
	s.acked = nil
	s.retries.Store(0)

	if *chaos != "" {
		go func() {
			time.Sleep(*chaosAt)
			fmt.Printf("chaos at +%s: %s\n", *chaosAt, *chaos)
			cmd := exec.Command("/bin/sh", "-c", *chaos) //nolint:gosec // operator-supplied chaos command
			outp, err := cmd.CombinedOutput()
			fmt.Printf("chaos done (err=%v): %s\n", err, strings.TrimSpace(string(outp)))
		}()
	}

	t0 := time.Now()
	s.sendAll(stream, *batch, *conc, *eps)
	sendDur := time.Since(t0)
	acked := append([]string(nil), s.acked...)
	fmt.Printf("stream sent in %s: %d acked (%.0f eps), %d request retries\n", sendDur.Round(time.Millisecond), len(acked),
		float64(len(acked))/sendDur.Seconds(), s.retries.Load())

	// wait until every acked id is stored
	waitStart := time.Now()
	var missing []string
	want := uniq(acked)
	for {
		n, err := db.CountDistinctEvents(ctx, runStart.Add(-time.Minute))
		must(err)
		if n >= uint64(len(want)) || time.Since(waitStart) > *drain {
			break
		}
		time.Sleep(2 * time.Second)
	}
	endToEnd := time.Since(t0)
	missing, err = db.MissingEventIDs(ctx, want)
	must(err)
	time.Sleep(5 * time.Second) // let the last alerts land
	alerts, err := db.AlertsSince(ctx, runStart.Add(-time.Minute))
	must(err)
	rep := pipeline.Validate(alerts, plan, len(benign))

	var lat []float64
	for _, a := range alerts {
		if a.Labels["run"] != "" { // live scenario alerts only
			lat = append(lat, a.LatencyMS())
		}
	}
	sort.Float64s(lat)
	report := map[string]any{
		"generated_at": time.Now().UTC().Format(time.RFC3339),
		"config": map[string]any{"events": *total, "target_eps": *eps, "batch": *batch, "concurrency": *conc,
			"scenario_rounds": *rounds, "seed": *seed, "chaos": *chaos, "chaos_at": chaosAt.String()},
		"history_events":          len(history),
		"stream_events":           len(stream),
		"attack_events":           len(attacks),
		"acknowledged":            len(want),
		"ingest_seconds":          round(sendDur.Seconds()),
		"ingest_eps":              round(float64(len(want)) / sendDur.Seconds()),
		"end_to_end_seconds":      round(endToEnd.Seconds()),
		"end_to_end_eps":          round(float64(len(want)) / endToEnd.Seconds()),
		"missing_acknowledged":    len(missing),
		"request_retries":         s.retries.Load(),
		"detection_latency_ms":    map[string]float64{"n": float64(len(lat)), "p50": pct(lat, .5), "p95": pct(lat, .95), "p99": pct(lat, .99), "max": pct(lat, 1)},
		"scenarios":               rep.Scenarios,
		"scenarios_passed":        rep.ScenariosPassed,
		"scenarios_total":         len(rep.Scenarios),
		"false_positive_alerts":   rep.FalsePositives,
		"false_positives_by_rule": rep.FPByRule,
		"total_alerts":            rep.TotalAlerts,
		"environment":             env(),
	}
	b, _ := json.MarshalIndent(report, "", "  ")
	must(os.WriteFile(*out, b, 0o644))
	fmt.Printf("end-to-end %s (%.0f eps); missing acked: %d; scenarios %d/%d; FP alerts %d; latency p50 %.0f ms p95 %.0f ms\n",
		endToEnd.Round(time.Millisecond), float64(len(want))/endToEnd.Seconds(), len(missing), rep.ScenariosPassed,
		len(rep.Scenarios), rep.FalsePositives, pct(lat, .5), pct(lat, .95))
	if len(missing) > 0 {
		fmt.Printf("first missing ids: %v\n", missing[:min(5, len(missing))])
		os.Exit(3)
	}
}

type sender struct {
	url     string
	client  *http.Client
	mu      sync.Mutex
	acked   []string
	retries atomic.Int64
}

// sendAll posts events in batches with bounded concurrency, paced to eps
// (0 = as fast as possible). A batch is retried until the server returns
// 202; only ids from a 202 response count as acknowledged.
func (s *sender) sendAll(evs []event.Event, batch, conc, eps int) {
	jobs := make(chan []event.Event, conc*2)
	var wg sync.WaitGroup
	for i := 0; i < conc; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for b := range jobs {
				s.post(b)
			}
		}()
	}
	start := time.Now()
	for i := 0; i < len(evs); i += batch {
		if eps > 0 {
			due := start.Add(time.Duration(float64(i) / float64(eps) * float64(time.Second)))
			time.Sleep(time.Until(due))
		}
		jobs <- evs[i:min(i+batch, len(evs))]
	}
	close(jobs)
	wg.Wait()
}

func (s *sender) post(evs []event.Event) {
	var buf bytes.Buffer
	for i := range evs {
		buf.Write(evs[i].Marshal())
		buf.WriteByte('\n')
	}
	body := buf.Bytes()
	for attempt := 0; ; attempt++ {
		resp, err := s.client.Post(s.url+"?return_ids=1", "application/x-ndjson", bytes.NewReader(body))
		if err == nil && resp.StatusCode == http.StatusAccepted {
			var r struct {
				IDs      []string `json:"ids"`
				Rejected []any    `json:"rejected"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&r)
			_ = resp.Body.Close()
			if len(r.Rejected) > 0 {
				fmt.Fprintf(os.Stderr, "server rejected %d events: %v\n", len(r.Rejected), r.Rejected[0])
			}
			s.mu.Lock()
			s.acked = append(s.acked, r.IDs...)
			s.mu.Unlock()
			return
		}
		if resp != nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}
		s.retries.Add(1)
		time.Sleep(time.Duration(min(100*(attempt+1), 2000)) * time.Millisecond)
	}
}

func uniq(xs []string) []string {
	seen := make(map[string]bool, len(xs))
	out := xs[:0:0]
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func pct(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	return round(sorted[int(q*float64(len(sorted)-1))])
}

func round(f float64) float64 { return float64(int64(f*100+0.5)) / 100 }

func env() map[string]any {
	e := map[string]any{"goos": runtime.GOOS, "goarch": runtime.GOARCH, "cpus": runtime.NumCPU(), "go": runtime.Version(),
		"note": "Kafka (1 broker), ClickHouse, Redis, ingest, detector workers, sink and this load generator on one machine"}
	if b, err := exec.Command("sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil {
		e["cpu"] = strings.TrimSpace(string(b))
	}
	if b, err := exec.Command("sysctl", "-n", "hw.memsize").Output(); err == nil {
		if v, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil {
			e["memory_gb"] = v >> 30
		}
	}
	return e
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// waitLag blocks until the consumer group has no lag on the events topic,
// so baseline history does not sit in front of the measured stream.
func waitLag(ctx context.Context, brokers, group string, max time.Duration) {
	cl, err := kgo.NewClient(kgo.SeedBrokers(strings.Split(brokers, ",")...))
	must(err)
	defer cl.Close()
	deadline := time.Now().Add(max)
	for time.Now().Before(deadline) {
		lag, err := tsstream.Lag(ctx, cl, group, tsstream.TopicEvents)
		if err == nil && lag == 0 {
			return
		}
		time.Sleep(time.Second)
	}
	fmt.Println("warning: detector lag did not reach zero before streaming")
}
