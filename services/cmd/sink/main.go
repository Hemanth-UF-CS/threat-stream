// Command sink writes events and alerts from Kafka into ClickHouse.
package main

import (
	"context"
	"os"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/store"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/stream"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/svc"
)

func main() {
	log := svc.Logger("sink")
	ctx, stop := svc.Context()
	defer stop()
	brokers := svc.Brokers()
	if err := stream.EnsureTopics(ctx, brokers, svc.Replication()); err != nil {
		log.Error("topics", "err", err)
		os.Exit(1)
	}
	var db *store.ClickHouse
	var err error
	for i := 0; i < 30; i++ {
		if db, err = store.Open(ctx, svc.Env("TS_CLICKHOUSE_ADDR", "localhost:9000"), svc.Env("TS_CLICKHOUSE_DB", "threatstream")); err == nil {
			break
		}
		log.Info("waiting for clickhouse", "err", err)
		time.Sleep(time.Second)
	}
	if err != nil {
		log.Error("clickhouse", "err", err)
		os.Exit(1)
	}
	defer func() { _ = db.Close() }()
	cons, err := stream.Consumer(brokers, svc.Env("TS_GROUP", "ts-sink"), []string{stream.TopicEvents, stream.TopicAlerts})
	if err != nil {
		log.Error("kafka", "err", err)
		os.Exit(1)
	}
	reg := svc.Registry()
	s := store.NewSink(cons, db, reg, log)
	svc.Admin(ctx, svc.Env("TS_ADMIN_ADDR", ":9103"), reg, func() error { return db.Ping(context.Background()) }, log)
	log.Info("sink started")
	err = s.Run(ctx)
	cons.Close()
	if err != nil && ctx.Err() == nil {
		log.Error("sink stopped", "err", err)
		os.Exit(1)
	}
}
