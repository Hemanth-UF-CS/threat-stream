// Command detector consumes events, runs detections and publishes alerts.
package main

import (
	"context"
	"os"
	"time"

	"github.com/redis/go-redis/v9"
	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/anomaly"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/correlate"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/pipeline"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/stream"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/svc"
)

func main() {
	log := svc.Logger("detector")
	ctx, stop := svc.Context()
	defer stop()
	brokers := svc.Brokers()
	if err := stream.EnsureTopics(ctx, brokers, svc.Replication()); err != nil {
		log.Error("topics", "err", err)
		os.Exit(1)
	}
	rdb := redis.NewClient(&redis.Options{Addr: svc.Env("TS_REDIS_ADDR", "localhost:6379"), DB: svc.EnvInt("TS_REDIS_DB", 0), PoolSize: 64,
		ReadTimeout: 500 * time.Millisecond, WriteTimeout: 500 * time.Millisecond})
	defer func() { _ = rdb.Close() }()
	state := anomaly.NewCachedState(rdb, 500_000)
	proc, err := pipeline.Build(pipeline.Options{
		RulesDir:       svc.Env("TS_RULES_DIR", "../rules"),
		ForestPath:     svc.Env("TS_IFOREST", "../ml/models/iforest.json"),
		Correlation:    correlate.NewRedis(rdb),
		AnomalyState:   state,
		SuppressWindow: svc.EnvDuration("TS_SUPPRESS_WINDOW", 10*time.Minute),
	})
	if err != nil {
		log.Error("build pipeline", "err", err)
		os.Exit(1)
	}
	// Partition ownership changes invalidate the local state cache.
	onChange := func(ctx context.Context, _ *kgo.Client, _ map[string][]int32) {
		if err := state.Invalidate(ctx); err != nil {
			log.Error("state flush on rebalance", "err", err)
		}
	}
	cons, err := stream.Consumer(brokers, svc.Env("TS_GROUP", "ts-detector"), []string{stream.TopicEvents},
		kgo.OnPartitionsRevoked(onChange), kgo.OnPartitionsAssigned(onChange), kgo.OnPartitionsLost(onChange))
	if err != nil {
		log.Error("kafka consumer", "err", err)
		os.Exit(1)
	}
	prod, err := stream.Producer(brokers)
	if err != nil {
		log.Error("kafka producer", "err", err)
		os.Exit(1)
	}
	reg := svc.Registry()
	w := pipeline.NewWorker(cons, prod, proc, reg, log)
	svc.Admin(ctx, svc.Env("TS_ADMIN_ADDR", ":9102"), reg, func() error { return rdb.Ping(context.Background()).Err() }, log)
	log.Info("detector started", "rules", len(proc.Engine.Rules()), "correlations", len(proc.Engine.Correlations()),
		"iforest", proc.Anomaly.Forest != nil)
	err = w.Run(ctx)
	cons.Close() // leaves the group promptly so partitions move now, not after session timeout
	prod.Close()
	if err != nil && ctx.Err() == nil {
		log.Error("worker stopped", "err", err)
		os.Exit(1)
	}
}
