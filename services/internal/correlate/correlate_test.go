package correlate

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/sigma"
)

type ev map[string]string

func (e ev) Get(k string) (string, bool) { v, ok := e[k]; return v, ok }

const rules = `
title: failed logon
id: base-fail
name: failed_logon
logsource: {category: authentication}
detection: {sel: {outcome: failure}, condition: sel}
---
title: successful logon
id: base-ok
name: ok_logon
logsource: {category: authentication}
detection: {sel: {outcome: success}, condition: sel}
---
title: brute force
id: corr-bf
correlation: {type: event_count, rules: [failed_logon], group-by: [user], timespan: 5m, condition: {gte: 5}}
---
title: password spray
id: corr-spray
correlation: {type: value_count, rules: [failed_logon], group-by: [src_ip], timespan: 10m, condition: {field: user, gte: 4}}
---
title: brute force then success
id: corr-temporal
correlation: {type: temporal, rules: [failed_logon, ok_logon], group-by: [user], timespan: 10m}
`

func setup(t *testing.T, store Store) (*Correlator, *sigma.Engine) {
	t.Helper()
	rs, err := sigma.ParseRules([]byte(rules))
	if err != nil {
		t.Fatal(err)
	}
	e, err := sigma.NewEngine(rs)
	if err != nil {
		t.Fatal(err)
	}
	return New(store, e), e
}

func stores(t *testing.T) map[string]func() Store {
	return map[string]func() Store{
		"memory": func() Store { return NewMemory() },
		"redis": func() Store {
			mr := miniredis.RunT(t)
			return NewRedis(redis.NewClient(&redis.Options{Addr: mr.Addr()}))
		},
	}
}

func feed(t *testing.T, c *Correlator, e *sigma.Engine, base string, events []ev, start time.Time, step time.Duration) []Fired {
	t.Helper()
	var all []Fired
	for i, x := range events {
		f, err := c.Observe(context.Background(), e.Rule(base), x, fmt.Sprintf("e%d", i), start.Add(time.Duration(i)*step))
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, f...)
	}
	return all
}

func only(fs []Fired, id string) []Fired {
	var out []Fired
	for _, f := range fs {
		if f.Rule.ID == id {
			out = append(out, f)
		}
	}
	return out
}

func TestEventCountFiresAtThresholdOnce(t *testing.T) {
	for name, mk := range stores(t) {
		t.Run(name, func(t *testing.T) {
			c, e := setup(t, mk())
			var evs []ev
			for i := 0; i < 12; i++ {
				evs = append(evs, ev{"user": "alice", "src_ip": "10.0.0.1", "outcome": "failure"})
			}
			fired := only(feed(t, c, e, "failed_logon", evs, time.Unix(1_700_000_000, 0), 10*time.Second), "corr-bf")
			if len(fired) != 1 {
				t.Fatalf("want one alert per window, got %d", len(fired))
			}
			if fired[0].Count != 5 || fired[0].Group != "user=alice" || len(fired[0].Evidence) != 5 {
				t.Fatalf("fired %+v", fired[0])
			}
		})
	}
}

func TestEventCountRespectsWindow(t *testing.T) {
	for name, mk := range stores(t) {
		t.Run(name, func(t *testing.T) {
			c, e := setup(t, mk())
			var evs []ev
			for i := 0; i < 20; i++ {
				evs = append(evs, ev{"user": "bob", "src_ip": "10.0.0.2", "outcome": "failure"})
			}
			// one failure every 2 minutes: never 5 inside 5 minutes
			if f := only(feed(t, c, e, "failed_logon", evs, time.Unix(1_700_000_000, 0), 2*time.Minute), "corr-bf"); len(f) != 0 {
				t.Fatalf("slow failures should not fire, got %d", len(f))
			}
		})
	}
}

func TestGroupsAreIndependent(t *testing.T) {
	c, e := setup(t, NewMemory())
	var evs []ev
	for i := 0; i < 8; i++ {
		evs = append(evs, ev{"user": fmt.Sprintf("u%d", i%2), "src_ip": "10.0.0.3", "outcome": "failure"})
	}
	if f := only(feed(t, c, e, "failed_logon", evs, time.Unix(1_700_000_000, 0), time.Second), "corr-bf"); len(f) != 0 {
		t.Fatal("4 failures each for two users must not add up to one alert")
	}
}

func TestValueCountPasswordSpray(t *testing.T) {
	for name, mk := range stores(t) {
		t.Run(name, func(t *testing.T) {
			c, e := setup(t, mk())
			var evs []ev
			for _, u := range []string{"a", "b", "a", "c", "b", "d", "e"} {
				evs = append(evs, ev{"user": u, "src_ip": "198.51.100.7", "outcome": "failure"})
			}
			f := only(feed(t, c, e, "failed_logon", evs, time.Unix(1_700_000_000, 0), 30*time.Second), "corr-spray")
			if len(f) != 1 || f[0].Count != 4 || f[0].Group != "src_ip=198.51.100.7" {
				t.Fatalf("spray: %+v", f)
			}
		})
	}
}

func TestTemporalNeedsAllSubRules(t *testing.T) {
	for name, mk := range stores(t) {
		t.Run(name, func(t *testing.T) {
			c, e := setup(t, mk())
			ts := time.Unix(1_700_000_000, 0)
			x := ev{"user": "carol", "src_ip": "10.0.0.9"}
			ctx := context.Background()
			f, _ := c.Observe(ctx, e.Rule("failed_logon"), x, "e1", ts)
			if len(only(f, "corr-temporal")) != 0 {
				t.Fatal("one sub-rule is not enough")
			}
			f, _ = c.Observe(ctx, e.Rule("ok_logon"), x, "e2", ts.Add(3*time.Minute))
			if len(only(f, "corr-temporal")) != 1 {
				t.Fatal("failure then success within window should fire")
			}
			c2, e2 := setup(t, mk())
			_, _ = c2.Observe(ctx, e2.Rule("failed_logon"), x, "e1", ts)
			f, _ = c2.Observe(ctx, e2.Rule("ok_logon"), x, "e2", ts.Add(30*time.Minute))
			if len(only(f, "corr-temporal")) != 0 {
				t.Fatal("outside the window should not fire")
			}
		})
	}
}

func TestMissingGroupFieldSkipped(t *testing.T) {
	c, e := setup(t, NewMemory())
	var evs []ev
	for i := 0; i < 10; i++ {
		evs = append(evs, ev{"outcome": "failure"})
	}
	if f := feed(t, c, e, "failed_logon", evs, time.Unix(1_700_000_000, 0), time.Second); len(f) != 0 {
		t.Fatal("events without the group-by field cannot correlate")
	}
}

func TestWindowIDDeterministic(t *testing.T) {
	// The same events replayed into a fresh store produce the same alert id,
	// which is what lets the alert table dedupe reprocessing after a crash.
	ids := map[string]bool{}
	for i := 0; i < 2; i++ {
		c, e := setup(t, NewMemory())
		var evs []ev
		for j := 0; j < 5; j++ {
			evs = append(evs, ev{"user": "dave", "outcome": "failure"})
		}
		for _, f := range only(feed(t, c, e, "failed_logon", evs, time.Unix(1_700_000_100, 0), time.Second), "corr-bf") {
			ids[f.WindowID] = true
		}
	}
	if len(ids) != 1 {
		t.Fatalf("replay produced %d distinct alert ids", len(ids))
	}
}

func TestFailoverContinuesWindow(t *testing.T) {
	// Two correlators sharing one Redis = a worker dying mid-window and a
	// new owner taking the partition. The window must continue, not restart.
	mr := miniredis.RunT(t)
	store := func() Store { return NewRedis(redis.NewClient(&redis.Options{Addr: mr.Addr()})) }
	a, e := setup(t, store())
	b, _ := setup(t, store())
	x := ev{"user": "erin", "outcome": "failure"}
	ts := time.Unix(1_700_000_000, 0)
	for i := 0; i < 3; i++ {
		_, _ = a.Observe(context.Background(), e.Rule("failed_logon"), x, fmt.Sprintf("a%d", i), ts.Add(time.Duration(i)*time.Second))
	}
	var fired []Fired
	for i := 0; i < 2; i++ {
		f, _ := b.Observe(context.Background(), e.Rule("failed_logon"), x, fmt.Sprintf("b%d", i), ts.Add(time.Duration(3+i)*time.Second))
		fired = append(fired, only(f, "corr-bf")...)
	}
	if len(fired) != 1 {
		t.Fatal("new owner should complete the window started by the old one")
	}
}

func TestChainedCorrelation(t *testing.T) {
	rs, err := sigma.ParseRules([]byte(`
title: failed logon
id: f
name: failed_logon
logsource: {category: authentication}
detection: {sel: {outcome: failure}, condition: sel}
---
title: ok logon
id: o
name: ok_logon
logsource: {category: authentication}
detection: {sel: {outcome: success}, condition: sel}
---
title: burst
id: burst
name: failure_burst
correlation: {type: event_count, rules: [failed_logon], group-by: [user], timespan: 5m, condition: {gte: 5}}
---
title: burst then success
id: chain
correlation: {type: temporal, rules: [failure_burst, ok_logon], group-by: [user], timespan: 10m}
`))
	if err != nil {
		t.Fatal(err)
	}
	e, err := sigma.NewEngine(rs)
	if err != nil {
		t.Fatal(err)
	}
	if e.Alerts(e.Rule("failure_burst")) {
		t.Fatal("a correlation feeding another should not alert by itself")
	}
	ctx := context.Background()
	ts := time.Unix(1_700_000_000, 0)
	run := func(failures int) bool {
		c := New(NewMemory(), e)
		x := ev{"user": "frank"}
		for i := 0; i < failures; i++ {
			_, _ = c.Observe(ctx, e.Rule("failed_logon"), x, fmt.Sprintf("f%d", i), ts.Add(time.Duration(i)*time.Second))
		}
		f, _ := c.Observe(ctx, e.Rule("ok_logon"), x, "ok", ts.Add(time.Minute))
		return len(only(f, "chain")) == 1
	}
	if run(1) {
		t.Fatal("a single typo followed by success must not fire")
	}
	if !run(6) {
		t.Fatal("a burst of failures followed by success should fire")
	}
}

func TestEvidenceLimitedToWindow(t *testing.T) {
	for name, mk := range stores(t) {
		t.Run(name, func(t *testing.T) {
			c, e := setup(t, mk())
			ctx := context.Background()
			x := ev{"user": "gus"}
			ts := time.Unix(1_700_000_000, 0)
			// an old success long before the window, then the real sequence
			_, _ = c.Observe(ctx, e.Rule("ok_logon"), x, "old", ts.Add(-24*time.Hour))
			_, _ = c.Observe(ctx, e.Rule("failed_logon"), x, "f1", ts)
			f, _ := c.Observe(ctx, e.Rule("ok_logon"), x, "new", ts.Add(time.Minute))
			fired := only(f, "corr-temporal")
			if len(fired) != 1 {
				t.Fatal("temporal should fire")
			}
			for _, id := range fired[0].Evidence {
				if id == "old" {
					t.Fatal("evidence from outside the window was attached")
				}
			}
		})
	}
}
