// Package stream wraps the Kafka client (franz-go) with ThreatStream's
// topics and producer/consumer settings.
package stream

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
)

const (
	TopicEvents = "ts.events"
	TopicAlerts = "ts.alerts"
	TopicDLQ    = "ts.events.dlq"
)

// Topics and partition counts. Events are keyed by entity, so partitions
// bound worker parallelism: 12 allows up to 12 detector workers.
var Topics = map[string]int32{TopicEvents: 12, TopicAlerts: 6, TopicDLQ: 3}

// Producer builds an idempotent producer that waits for all in-sync
// replicas. MaxBufferedRecords bounds memory: when it is full, Produce
// blocks, which the ingest service turns into backpressure (429).
func Producer(brokers []string, extra ...kgo.Opt) (*kgo.Client, error) {
	opts := append([]kgo.Opt{
		kgo.SeedBrokers(brokers...),
		kgo.RequiredAcks(kgo.AllISRAcks()),
		kgo.ProducerLinger(5 * time.Millisecond),
		kgo.ProducerBatchCompression(kgo.Lz4Compression()),
		kgo.MaxBufferedRecords(200_000),
		kgo.ProducerBatchMaxBytes(1 << 20),
		kgo.RecordDeliveryTimeout(30 * time.Second),
	}, extra...)
	return kgo.NewClient(opts...)
}

// Consumer builds a group consumer with manual commits. Offsets are only
// committed after the caller has made its output durable, which gives
// at-least-once processing.
func Consumer(brokers []string, group string, topics []string, extra ...kgo.Opt) (*kgo.Client, error) {
	opts := append([]kgo.Opt{
		kgo.SeedBrokers(brokers...),
		kgo.ConsumerGroup(group),
		kgo.ConsumeTopics(topics...),
		kgo.DisableAutoCommit(),
		kgo.Balancers(kgo.CooperativeStickyBalancer()),
		kgo.BlockRebalanceOnPoll(),
		kgo.FetchMaxWait(100 * time.Millisecond),
		kgo.FetchMaxBytes(16 << 20),
		kgo.SessionTimeout(10 * time.Second),
		kgo.HeartbeatInterval(1 * time.Second),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
	}, extra...)
	return kgo.NewClient(opts...)
}

// EnsureTopics creates missing topics; existing ones are left alone.
func EnsureTopics(ctx context.Context, brokers []string, replication int16) error {
	cl, err := kgo.NewClient(kgo.SeedBrokers(brokers...))
	if err != nil {
		return err
	}
	defer cl.Close()
	adm := kadm.NewClient(cl)
	for name, parts := range Topics {
		res, err := adm.CreateTopic(ctx, parts, replication, map[string]*string{"retention.ms": ptr("86400000")}, name)
		if err == nil {
			err = res.Err
		}
		// Several services start at once and race to create topics; losing
		// the race is success.
		if err != nil && !errors.Is(err, kerr.TopicAlreadyExists) {
			return fmt.Errorf("create %s: %w", name, err)
		}
	}
	return nil
}

func ptr(s string) *string { return &s }

// Lag returns the group's total lag on topic.
func Lag(ctx context.Context, cl *kgo.Client, group, topic string) (int64, error) {
	adm := kadm.NewClient(cl)
	lags, err := adm.Lag(ctx, group)
	if err != nil {
		return 0, err
	}
	var total int64
	for _, gl := range lags {
		if gl.FetchErr != nil {
			return 0, gl.FetchErr
		}
		for t, parts := range gl.Lag {
			if t != topic {
				continue
			}
			for _, l := range parts {
				if l.Lag > 0 {
					total += l.Lag
				}
			}
		}
	}
	return total, nil
}
