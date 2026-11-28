package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/stream"
)

// Worker consumes events, runs the Processor and publishes alerts.
//
// Delivery: at least once. Each poll is processed (partitions in parallel,
// records within a partition in order), the resulting alerts and dead
// letters are produced and acknowledged, and only then are the polled
// offsets committed. A crash anywhere before the commit means the batch is
// redelivered; deterministic alert ids make the repeats idempotent.
type Worker struct {
	Consumer   *kgo.Client
	Producer   *kgo.Client
	Proc       *Processor
	Log        *slog.Logger
	MaxPoll    int
	MaxRetries int
	m          workerMetrics
}

type workerMetrics struct {
	events   prometheus.Counter
	alerts   *prometheus.CounterVec
	dlq      *prometheus.CounterVec
	retries  prometheus.Counter
	batchSec prometheus.Histogram
	latency  prometheus.Histogram
}

func NewWorker(consumer, producer *kgo.Client, proc *Processor, reg prometheus.Registerer, log *slog.Logger) *Worker {
	w := &Worker{Consumer: consumer, Producer: producer, Proc: proc, Log: log, MaxPoll: 500, MaxRetries: 5}
	w.m = workerMetrics{
		events: prometheus.NewCounter(prometheus.CounterOpts{Name: "ts_detector_events_total", Help: "Events processed."}),
		alerts: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ts_detector_alerts_total", Help: "Alerts emitted."},
			[]string{"level", "kind"}),
		dlq: prometheus.NewCounterVec(prometheus.CounterOpts{Name: "ts_detector_dlq_total", Help: "Events sent to the dead-letter topic."},
			[]string{"reason"}),
		retries: prometheus.NewCounter(prometheus.CounterOpts{Name: "ts_detector_retries_total", Help: "Event processing retries."}),
		batchSec: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "ts_detector_batch_seconds", Help: "Poll-to-commit time per batch.",
			Buckets: prometheus.ExponentialBuckets(0.001, 2, 14)}),
		latency: prometheus.NewHistogram(prometheus.HistogramOpts{Name: "ts_detection_latency_seconds",
			Help: "Ingestion to alert creation.", Buckets: prometheus.ExponentialBuckets(0.005, 2, 14)}),
	}
	if reg != nil {
		reg.MustRegister(w.m.events, w.m.alerts, w.m.dlq, w.m.retries, w.m.batchSec, w.m.latency)
	}
	return w
}

func (w *Worker) Run(ctx context.Context) error {
	for {
		fetches := w.Consumer.PollRecords(ctx, w.MaxPoll)
		if fetches.IsClientClosed() || ctx.Err() != nil {
			return ctx.Err()
		}
		fetches.EachError(func(t string, p int32, err error) {
			w.Log.Warn("fetch error", "topic", t, "partition", p, "err", err)
		})
		t0 := time.Now()
		var mu sync.Mutex
		var out []*kgo.Record
		var all []*kgo.Record
		var wg sync.WaitGroup
		fetches.EachPartition(func(p kgo.FetchTopicPartition) {
			all = append(all, p.Records...)
			wg.Add(1)
			go func(recs []*kgo.Record) {
				defer wg.Done()
				produced := w.processPartition(ctx, recs)
				mu.Lock()
				out = append(out, produced...)
				mu.Unlock()
			}(p.Records)
		})
		wg.Wait()
		// State must be durable before the alerts it produced are published
		// and before offsets move past the events that changed it.
		if f, ok := w.Proc.Anomaly.State.(interface{ Flush(context.Context) error }); ok {
			if err := f.Flush(ctx); err != nil {
				w.Consumer.AllowRebalance()
				return err
			}
		}
		if len(all) == 0 {
			w.Consumer.AllowRebalance()
			continue
		}
		if err := w.publish(ctx, out); err != nil {
			// Not committing: the batch is redelivered after restart or
			// rebalance. Exit so the orchestrator restarts us.
			w.Consumer.AllowRebalance()
			return err
		}
		if err := w.Consumer.CommitRecords(ctx, all...); err != nil {
			w.Log.Warn("commit failed; batch will be redelivered", "err", err)
		}
		w.Consumer.AllowRebalance()
		w.m.batchSec.Observe(time.Since(t0).Seconds())
	}
}

func (w *Worker) processPartition(ctx context.Context, recs []*kgo.Record) []*kgo.Record {
	var out []*kgo.Record
	for _, r := range recs {
		e, err := event.Unmarshal(r.Value)
		if err != nil {
			out = append(out, dlq(r, "decode", err))
			w.m.dlq.WithLabelValues("decode").Inc()
			continue
		}
		var alerts []Alert
		for attempt := 0; ; attempt++ {
			alerts, err = w.Proc.Process(ctx, e)
			if err == nil || attempt >= w.MaxRetries || ctx.Err() != nil {
				break
			}
			w.m.retries.Inc()
			time.Sleep(time.Duration(50<<attempt) * time.Millisecond)
		}
		if err != nil {
			// State backend kept failing. Park the event for replay rather
			// than block the partition or drop it.
			out = append(out, dlq(r, "processing", err))
			w.m.dlq.WithLabelValues("processing").Inc()
			continue
		}
		w.m.events.Inc()
		for i := range alerts {
			a := &alerts[i]
			b, _ := json.Marshal(a)
			out = append(out, &kgo.Record{Topic: stream.TopicAlerts, Key: []byte(a.ID), Value: b})
			w.m.alerts.WithLabelValues(a.Level, a.Kind).Inc()
			w.m.latency.Observe(a.CreatedAt.Sub(a.IngestedAt).Seconds())
		}
	}
	return out
}

func dlq(r *kgo.Record, reason string, err error) *kgo.Record {
	return &kgo.Record{Topic: stream.TopicDLQ, Key: r.Key, Value: r.Value, Headers: []kgo.RecordHeader{
		{Key: "reason", Value: []byte(reason)}, {Key: "error", Value: []byte(err.Error())},
		{Key: "source_partition", Value: []byte(strconv.Itoa(int(r.Partition)))},
	}}
}

func (w *Worker) publish(ctx context.Context, recs []*kgo.Record) error {
	if len(recs) == 0 {
		return nil
	}
	for attempt := 0; attempt < 10; attempt++ {
		res := w.Producer.ProduceSync(ctx, recs...)
		err := res.FirstErr()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		w.Log.Warn("publish failed, retrying", "err", err, "attempt", attempt)
		// retry only what failed
		var failed []*kgo.Record
		for _, r := range res {
			if r.Err != nil {
				failed = append(failed, r.Record)
			}
		}
		recs = failed
		time.Sleep(time.Duration(100*(attempt+1)) * time.Millisecond)
	}
	return errors.New("could not publish alerts after retries")
}
