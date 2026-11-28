// Package correlate evaluates Sigma correlation rules (event_count,
// value_count, temporal) over sliding windows keyed by group-by fields.
//
// Window state lives behind the Store interface. The Redis store keeps it
// outside the worker, so when a worker dies and Kafka hands its partitions to
// another, the new owner continues the same windows instead of starting
// empty. Windows use event time, not arrival time, so replaying old data
// produces the same alerts as live processing.
package correlate

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strings"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/sigma"
)

// Store is the window state backend. Each method must be atomic for a key.
type Store interface {
	// Count adds member at ts to the window, trims entries older than
	// ts-window, and returns the number of distinct members. evidence is an
	// event id appended to a capped list for the alert.
	Count(ctx context.Context, key, member, evidence string, ts time.Time, window time.Duration) (int, error)
	// Mark records that sub-rule fired at ts and returns how many distinct
	// sub-rules fired within the window.
	Mark(ctx context.Context, key, sub, evidence string, ts time.Time, window time.Duration) (int, error)
	// Suppress returns true (fire) if key has not fired in the last window,
	// measured in event time, and records (ts, eventID) as the last firing.
	// The same eventID always fires again: a worker that crashed after
	// recording the firing but before publishing the alert must re-emit it
	// when the event is redelivered (the alert id is deterministic, so
	// downstream dedupes it).
	Suppress(ctx context.Context, key, eventID string, ts time.Time, window time.Duration) (bool, error)
	// Evidence returns up to n recent evidence ids for key recorded at or
	// after since (the correlation window), newest first.
	Evidence(ctx context.Context, key string, n int, since time.Time) ([]string, error)
}

// Getter is the event view the correlator needs.
type Getter interface {
	Get(field string) (string, bool)
}

type Fired struct {
	Rule     *sigma.Rule
	Group    string // "user=alice,host=ws1"
	Count    int
	Evidence []string
	WindowID string
}

type Correlator struct {
	store Store
	// byBase maps a base rule id to the correlations that reference it.
	byBase map[string][]*sigma.Rule
}

func New(store Store, e *sigma.Engine) *Correlator {
	c := &Correlator{store: store, byBase: map[string][]*sigma.Rule{}}
	for _, cr := range e.Correlations() {
		for _, ref := range cr.Correlation.Rules {
			base := e.Rule(ref)
			c.byBase[base.ID] = append(c.byBase[base.ID], cr)
		}
	}
	return c
}

// Interested reports whether any correlation uses base rule id.
func (c *Correlator) Interested(baseID string) bool { return len(c.byBase[baseID]) > 0 }

// Observe feeds one base-rule hit into every correlation that references it
// and returns the correlations that crossed their threshold.
func (c *Correlator) Observe(ctx context.Context, base *sigma.Rule, ev Getter, eventID string, ts time.Time) ([]Fired, error) {
	return c.observe(ctx, base, ev, eventID, ts, 0)
}

func (c *Correlator) observe(ctx context.Context, base *sigma.Rule, ev Getter, eventID string, ts time.Time, depth int) ([]Fired, error) {
	if depth > 4 {
		return nil, nil // chains are validated acyclic; this bounds pathological depth
	}
	var out []Fired
	for _, cr := range c.byBase[base.ID] {
		corr := cr.Correlation
		group, ok := groupKey(corr.GroupBy, ev)
		if !ok {
			continue // event lacks a group-by field; it cannot belong to a group
		}
		key := "corr:" + cr.ID + ":" + group
		var n int
		var err error
		switch corr.Type {
		case "event_count":
			n, err = c.store.Count(ctx, key, eventID, eventID, ts, corr.Window)
		case "value_count":
			v, has := ev.Get(corr.Field)
			if !has || v == "" {
				continue
			}
			n, err = c.store.Count(ctx, key, strings.ToLower(v), eventID, ts, corr.Window)
		case "temporal":
			n, err = c.store.Mark(ctx, key, base.Key(), eventID, ts, corr.Window)
		}
		if err != nil {
			return out, err
		}
		if !corr.Compare(n) {
			continue
		}
		// Fire at most once per window per group. The alert id is derived
		// from the group and the event that crossed the threshold, so
		// reprocessing the same events after a crash yields the same id and
		// the alert table dedupes it.
		fire, err := c.store.Suppress(ctx, "fired:"+key, eventID, ts, corr.Window)
		if err != nil {
			return out, err
		}
		if !fire {
			continue
		}
		windowID := key + ":" + eventID
		evidence, err := c.store.Evidence(ctx, key, 50, ts.Add(-corr.Window))
		if err != nil {
			return out, err
		}
		out = append(out, Fired{Rule: cr, Group: group, Count: n, Evidence: evidence, WindowID: hashID(windowID)})
		// chained correlations: this firing is a hit for any rule built on it
		more, err := c.observe(ctx, cr, ev, eventID, ts, depth+1)
		if err != nil {
			return out, err
		}
		out = append(out, more...)
	}
	return out, nil
}

func groupKey(fields []string, ev Getter) (string, bool) {
	if len(fields) == 0 {
		return "*", true
	}
	parts := make([]string, 0, len(fields))
	sorted := append([]string(nil), fields...)
	sort.Strings(sorted)
	for _, f := range sorted {
		v, ok := ev.Get(f)
		if !ok || v == "" {
			return "", false
		}
		parts = append(parts, f+"="+strings.ToLower(v))
	}
	return strings.Join(parts, ","), true
}

func hashID(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:12])
}
