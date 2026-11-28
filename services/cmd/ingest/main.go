// Command ingest accepts security events over HTTP and produces them to Kafka.
package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/ingest"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/stream"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/svc"
)

func main() {
	log := svc.Logger("ingest")
	ctx, stop := svc.Context()
	defer stop()
	brokers := svc.Brokers()
	if err := stream.EnsureTopics(ctx, brokers, svc.Replication()); err != nil {
		log.Error("topics", "err", err)
		os.Exit(1)
	}
	prod, err := stream.Producer(brokers)
	if err != nil {
		log.Error("kafka", "err", err)
		os.Exit(1)
	}
	defer prod.Close()
	reg := svc.Registry()
	s := ingest.New(prod, reg, log)
	s.MaxInFlight = svc.EnvInt("TS_INGEST_MAX_INFLIGHT", 64)
	svc.Admin(ctx, svc.Env("TS_ADMIN_ADDR", ":9101"), reg, func() error { return prod.Ping(context.Background()) }, log)

	mux := http.NewServeMux()
	mux.Handle("POST /v1/events", s)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	srv := &http.Server{Addr: svc.Env("TS_INGEST_ADDR", ":8081"), Handler: mux, ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout: 60 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx) // drains in-flight requests, which finish their produce
	}()
	log.Info("ingest listening", "addr", srv.Addr, "brokers", brokers)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("listen", "err", err)
		os.Exit(1)
	}
	if err := prod.Flush(context.Background()); err != nil {
		log.Error("flush on shutdown", "err", err)
	}
}
