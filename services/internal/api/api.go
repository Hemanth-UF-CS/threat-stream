// Package api serves the SOC dashboard: alerts, evidence, stats, the rule
// catalogue, investigations, and a live alert stream.
package api

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/investigate"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/mitre"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/pipeline"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/sigma"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/store"
)

type Server struct {
	DB           *store.ClickHouse
	Engine       *sigma.Engine
	Investigator *investigate.Investigator
	Hub          *Hub
	Log          *slog.Logger
	Static       string // built dashboard directory
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/alerts", s.alerts)
	mux.HandleFunc("GET /api/alerts/{id}", s.alert)
	mux.HandleFunc("POST /api/alerts/{id}/investigate", s.investigate)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/rules", s.rules)
	mux.HandleFunc("GET /api/attack", s.attack)
	mux.HandleFunc("GET /api/stream", s.stream)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	if s.Static != "" {
		mux.Handle("GET /", http.FileServer(http.Dir(s.Static)))
	}
	return headers(mux)
}

func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		next.ServeHTTP(w, r)
	})
}

func window(r *http.Request) time.Time {
	d, err := time.ParseDuration(r.URL.Query().Get("window"))
	if err != nil || d <= 0 || d > 30*24*time.Hour {
		d = time.Hour
	}
	return time.Now().Add(-d)
}

func (s *Server) alerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	as, err := s.DB.Alerts(r.Context(), store.AlertQuery{Since: window(r), Level: q.Get("level"), Technique: q.Get("technique"),
		RuleID: q.Get("rule"), Entity: q.Get("entity"), Limit: limit})
	if err != nil {
		s.fail(w, err)
		return
	}
	if as == nil {
		as = []pipeline.Alert{}
	}
	writeJSON(w, map[string]any{"alerts": as})
}

func (s *Server) alert(w http.ResponseWriter, r *http.Request) {
	a, err := s.DB.Alert(r.Context(), r.PathValue("id"))
	if err != nil {
		s.fail(w, err)
		return
	}
	if a == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	evs, err := s.DB.EventsByID(r.Context(), a.EventIDs)
	if err != nil {
		s.fail(w, err)
		return
	}
	related, _ := s.DB.EventsAround(r.Context(), a.User, a.Host, a.EventTime, 15*time.Minute, 100)
	inv, _ := s.DB.Investigation(r.Context(), a.ID)
	writeJSON(w, map[string]any{"alert": a, "evidence": evs, "related": related, "investigation": inv})
}

func (s *Server) investigate(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	a, err := s.DB.Alert(ctx, r.PathValue("id"))
	if err != nil || a == nil {
		http.Error(w, "alert not found", http.StatusNotFound)
		return
	}
	evs, err := s.DB.EventsByID(ctx, a.EventIDs)
	if err != nil {
		s.fail(w, err)
		return
	}
	related, _ := s.DB.EventsAround(ctx, a.User, a.Host, a.EventTime, 30*time.Minute, 200)
	rep := s.Investigator.Investigate(ctx, a, evs, related)
	if err := s.DB.SaveInvestigation(ctx, a.ID, rep.Model, rep.Mode, rep); err != nil {
		s.Log.Warn("save investigation", "err", err)
	}
	writeJSON(w, rep)
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	st, err := s.DB.Stats(r.Context(), window(r))
	if err != nil {
		s.fail(w, err)
		return
	}
	writeJSON(w, st)
}

type ruleInfo struct {
	ID          string            `json:"id"`
	Title       string            `json:"title"`
	Level       string            `json:"level"`
	Kind        string            `json:"kind"`
	Description string            `json:"description,omitempty"`
	Techniques  []mitre.Technique `json:"techniques"`
	Alerts      bool              `json:"alerts"`
}

func (s *Server) rules(w http.ResponseWriter, _ *http.Request) {
	var out []ruleInfo
	for _, r := range append(append([]*sigma.Rule{}, s.Engine.Rules()...), s.Engine.Correlations()...) {
		kind := "sigma"
		if r.IsCorrelation() {
			kind = "correlation:" + r.Correlation.Type
		}
		var ts []mitre.Technique
		for _, t := range r.Techniques() {
			ts = append(ts, mitre.Lookup(t))
		}
		out = append(out, ruleInfo{r.ID, r.Title, r.Level, kind, r.Description, ts, s.Engine.Alerts(r)})
	}
	out = append(out, []ruleInfo{
		{"anomaly-impossible-travel", "Impossible travel", "high", "anomaly", "Consecutive logins too far apart to travel", []mitre.Technique{mitre.Lookup("T1078")}, true},
		{"anomaly-login-hour", "Login at an unusual hour", "medium", "anomaly", "Per-user login-hour baseline", []mitre.Technique{mitre.Lookup("T1078")}, true},
		{"anomaly-egress", "Outbound volume above host baseline", "medium", "anomaly", "Per-host z-score of flow size", []mitre.Technique{mitre.Lookup("T1048")}, true},
		{"anomaly-iforest", "Anomalous network flow", "high", "anomaly", "Isolation Forest over flow features", []mitre.Technique{mitre.Lookup("T1048")}, true},
	}...)
	writeJSON(w, map[string]any{"rules": out})
}

// attack returns the technique catalogue with tactic order, for the matrix.
func (s *Server) attack(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, map[string]any{"tactics": mitre.TacticOrder, "techniques": mitre.All()})
}

func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	fl, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, "streaming unsupported", http.StatusInternalServerError)
		return
	}
	ch, cancel := s.Hub.Subscribe()
	defer cancel()
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	fl.Flush()
	ping := time.NewTicker(15 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			_, _ = w.Write([]byte(": ping\n\n"))
			fl.Flush()
		case b := <-ch:
			_, _ = w.Write(append(append([]byte("event: alert\ndata: "), b...), '\n', '\n'))
			fl.Flush()
		}
	}
}

func (s *Server) fail(w http.ResponseWriter, err error) {
	s.Log.Error("api", "err", err)
	http.Error(w, "internal error", http.StatusInternalServerError)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// Hub fans alert JSON out to SSE subscribers; slow ones miss messages.
type Hub struct {
	mu   sync.Mutex
	subs map[chan []byte]struct{}
}

func NewHub() *Hub { return &Hub{subs: map[chan []byte]struct{}{}} }

func (h *Hub) Subscribe() (<-chan []byte, func()) {
	ch := make(chan []byte, 64)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() { h.mu.Lock(); delete(h.subs, ch); h.mu.Unlock() }
}

func (h *Hub) Publish(b []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs {
		select {
		case ch <- b:
		default:
		}
	}
}

// Feed reads alerts from Kafka (no consumer group: every API replica sees
// every alert, starting from now) and publishes them to the hub.
func (h *Hub) Feed(ctx context.Context, poll func(context.Context) [][]byte) {
	for ctx.Err() == nil {
		for _, b := range poll(ctx) {
			h.Publish(b)
		}
	}
}
