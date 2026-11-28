// Package pipeline turns events into alerts. Processor holds the detection
// logic and knows nothing about Kafka; the worker in worker.go feeds it from
// a consumer group and commits offsets only after its output is durable.
package pipeline

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/anomaly"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/correlate"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/mitre"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/sigma"
)

type Alert struct {
	ID         string            `json:"id"`
	RuleID     string            `json:"rule_id"`
	Title      string            `json:"title"`
	Level      string            `json:"level"`
	Kind       string            `json:"kind"` // sigma | correlation | anomaly
	Techniques []mitre.Technique `json:"techniques"`
	Tactics    []string          `json:"tactics"`
	Entity     string            `json:"entity"`
	Host       string            `json:"host,omitempty"`
	User       string            `json:"user,omitempty"`
	SrcIP      string            `json:"src_ip,omitempty"`
	EventTime  time.Time         `json:"event_time"`  // time of the triggering event
	IngestedAt time.Time         `json:"ingested_at"` // when the triggering event entered the pipeline
	CreatedAt  time.Time         `json:"created_at"`
	EventIDs   []string          `json:"event_ids"`
	Count      int               `json:"count"`
	Score      float64           `json:"score,omitempty"`
	Reason     string            `json:"reason,omitempty"`
	// Labels copied from the triggering event (scenario ground truth) so
	// validation can match alerts to injections. Not used for detection.
	Labels map[string]string `json:"labels,omitempty"`
}

// LatencyMS is detection latency: from ingestion to alert creation.
func (a *Alert) LatencyMS() float64 {
	return float64(a.CreatedAt.Sub(a.IngestedAt).Microseconds()) / 1000
}

// Suppressor dedupes repeated single-event and anomaly alerts per entity.
type Suppressor interface {
	Suppress(ctx context.Context, key, eventID string, ts time.Time, window time.Duration) (bool, error)
}

type Processor struct {
	Engine     *sigma.Engine
	Correlator *correlate.Correlator
	Anomaly    *anomaly.Detectors
	Suppress   Suppressor
	// SuppressWindow collapses repeats of the same rule on the same entity
	// into one alert (event time).
	SuppressWindow time.Duration
	Now            func() time.Time
}

// Process evaluates one event. Errors are from state backends (Redis); the
// caller retries the event, which is safe because alert ids are
// deterministic and state updates are idempotent per event id.
func (p *Processor) Process(ctx context.Context, e *event.Event) ([]Alert, error) {
	cat, prod, svc := e.SigmaSource()
	var out []Alert
	for _, r := range p.Engine.Match(sigma.Source{Category: cat, Product: prod, Service: svc}, e) {
		if p.Correlator != nil && p.Correlator.Interested(r.ID) {
			fired, err := p.Correlator.Observe(ctx, r, e, e.ID, e.Time)
			if err != nil {
				return nil, err
			}
			for _, f := range fired {
				if !p.Engine.Alerts(f.Rule) {
					continue
				}
				a := p.newAlert(e, f.Rule, "correlation", f.WindowID)
				a.Entity, a.Count, a.EventIDs = f.Group, f.Count, f.Evidence
				a.Reason = describeCorrelation(f)
				out = append(out, a)
			}
		}
		if !p.Engine.Alerts(r) {
			continue
		}
		entity := e.EntityKey()
		ok, err := p.suppress(ctx, "sig:"+r.ID+":"+entity, e.ID, e.Time)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		a := p.newAlert(e, r, "sigma", hash(r.ID, e.ID))
		a.Entity, a.Count, a.EventIDs = entity, 1, []string{e.ID}
		out = append(out, a)
	}
	if p.Anomaly != nil {
		fs, err := p.Anomaly.Observe(ctx, e)
		if err != nil {
			return nil, err
		}
		for _, f := range fs {
			ok, err := p.suppress(ctx, "an:"+f.Detector+":"+f.Entity, e.ID, e.Time)
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			t := mitre.Lookup(f.Technique)
			a := Alert{ID: hash(f.Detector, e.ID), RuleID: f.Detector, Title: f.Title, Level: f.Level, Kind: "anomaly",
				Techniques: []mitre.Technique{t}, Tactics: t.Tactics, Entity: f.Entity, Score: f.Score, Reason: f.Reason,
				EventIDs: []string{e.ID}, Count: 1}
			p.fill(&a, e)
			out = append(out, a)
		}
	}
	return out, nil
}

func (p *Processor) suppress(ctx context.Context, key, eventID string, ts time.Time) (bool, error) {
	if p.Suppress == nil || p.SuppressWindow <= 0 {
		return true, nil
	}
	return p.Suppress.Suppress(ctx, key, eventID, ts, p.SuppressWindow)
}

func (p *Processor) newAlert(e *event.Event, r *sigma.Rule, kind, id string) Alert {
	var techs []mitre.Technique
	tactics := r.Tactics()
	for _, t := range r.Techniques() {
		mt := mitre.Lookup(t)
		techs = append(techs, mt)
		tactics = append(tactics, mt.Tactics...)
	}
	a := Alert{ID: id, RuleID: r.ID, Title: r.Title, Level: r.Level, Kind: kind, Techniques: techs, Tactics: uniq(tactics),
		Reason: r.Description}
	p.fill(&a, e)
	return a
}

func (p *Processor) fill(a *Alert, e *event.Event) {
	a.Host, a.User, a.SrcIP = e.Host, e.User, e.SrcIP
	a.EventTime, a.IngestedAt = e.Time, e.Ingested
	if a.IngestedAt.IsZero() {
		a.IngestedAt = e.Time
	}
	now := time.Now
	if p.Now != nil {
		now = p.Now
	}
	a.CreatedAt = now().UTC()
	if len(e.Labels) > 0 {
		a.Labels = map[string]string{}
		for k, v := range e.Labels {
			if k == "scenario" || k == "run" || k == "victim" {
				a.Labels[k] = v
			}
		}
	}
}

func describeCorrelation(f correlate.Fired) string {
	c := f.Rule.Correlation
	switch c.Type {
	case "event_count":
		return pluralise(f.Count, "matching event") + " for " + f.Group + " within " + c.Timespan
	case "value_count":
		return pluralise(f.Count, "distinct "+c.Field) + " for " + f.Group + " within " + c.Timespan
	}
	return "all of " + strings.Join(c.Rules, ", ") + " for " + f.Group + " within " + c.Timespan
}

func pluralise(n int, s string) string {
	if n == 1 {
		return "1 " + s
	}
	return itoa(n) + " " + s + "s"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

func hash(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(h[:12])
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if x != "" && !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	sort.Strings(out)
	return out
}
