// Command api serves the ThreatStream REST API, live alert stream and dashboard.
package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/api"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/investigate"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/sigma"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/store"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/stream"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/svc"
)

func main() {
	log := svc.Logger("api")
	ctx, stop := svc.Context()
	defer stop()
	db, err := store.Open(ctx, svc.Env("TS_CLICKHOUSE_ADDR", "localhost:9000"), svc.Env("TS_CLICKHOUSE_DB", "threatstream"))
	if err != nil {
		log.Error("clickhouse", "err", err)
		os.Exit(1)
	}
	rules, err := sigma.LoadDir(svc.Env("TS_RULES_DIR", "../rules"))
	if err != nil {
		log.Error("rules", "err", err)
		os.Exit(1)
	}
	eng, err := sigma.NewEngine(rules)
	if err != nil {
		log.Error("rules", "err", err)
		os.Exit(1)
	}
	inv := &investigate.Investigator{}
	if u := os.Getenv("TS_LLM_URL"); u != "" {
		inv.LLM = &investigate.LLM{URL: u, Key: os.Getenv("TS_LLM_API_KEY"), Model: svc.Env("TS_LLM_MODEL", "gpt-4o-mini"),
			Client: &http.Client{Timeout: 90 * time.Second}}
	}
	hub := api.NewHub()
	cl, err := kgo.NewClient(kgo.SeedBrokers(svc.Brokers()...), kgo.ConsumeTopics(stream.TopicAlerts),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtEnd()))
	if err != nil {
		log.Error("kafka", "err", err)
		os.Exit(1)
	}
	defer cl.Close()
	go hub.Feed(ctx, func(ctx context.Context) [][]byte {
		var out [][]byte
		cl.PollFetches(ctx).EachRecord(func(r *kgo.Record) { out = append(out, r.Value) })
		return out
	})
	s := &api.Server{DB: db, Engine: eng, Investigator: inv, Hub: hub, Log: log, Static: os.Getenv("TS_DASHBOARD_DIR")}
	srv := &http.Server{Addr: svc.Env("TS_API_ADDR", ":8090"), Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("api listening", "addr", srv.Addr, "llm", inv.LLM != nil)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("listen", "err", err)
		os.Exit(1)
	}
}
