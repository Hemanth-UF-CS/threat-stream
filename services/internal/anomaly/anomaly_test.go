package anomaly

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
)

const modelPath = "../../../ml/models/iforest.json"

func forest(t *testing.T) *IsolationForest {
	t.Helper()
	f, err := LoadIsolationForest(modelPath)
	if err != nil {
		t.Skipf("model not trained: %v", err)
	}
	return f
}

func TestForestMatchesSklearn(t *testing.T) {
	f := forest(t)
	b, err := os.ReadFile("testdata/iforest_parity.json")
	if err != nil {
		t.Skip("no parity file")
	}
	var p struct {
		Inputs [][]float64 `json:"inputs"`
		Scores []float64   `json:"scores"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatal(err)
	}
	for i, x := range p.Inputs {
		if got := f.ForestScore(x); math.Abs(got-p.Scores[i]) > 1e-9 {
			t.Fatalf("vector %d: go %.12f sklearn %.12f", i, got, p.Scores[i])
		}
	}
}

func TestEnvelopeCatchesExtrapolation(t *testing.T) {
	f := forest(t)
	exfil := &event.Event{Category: event.Network, DstIP: "203.0.113.5", DstPort: 8443, Bytes: 2_400_000_000,
		Fields: event.Fields{"bytes_in": "4096", "duration_ms": "1800000"}}
	x := Features(exfil)
	if f.ForestScore(x) >= f.Threshold {
		t.Log("forest alone flags the probe; envelope still required to be consistent")
	}
	if f.Score(x) < f.Threshold || f.OutsideEnvelope(x) == "" {
		t.Fatal("a 2.4 GB upload must be flagged via the envelope")
	}
	normal := &event.Event{Category: event.Network, DstIP: "203.0.113.5", DstPort: 443, Bytes: 8000,
		Fields: event.Fields{"bytes_in": "60000", "duration_ms": "900"}}
	if f.Score(Features(normal)) >= f.Threshold {
		t.Fatal("a typical flow was flagged")
	}
}

func TestLoadRejectsMismatchedModel(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(dir+"/m.json", []byte(`{"n_features":3,"max_samples":256,"trees":[{"feature":[-2],"threshold":[0],"left":[-1],"right":[-1],"n_samples":[1]}]}`), 0o600)
	if _, err := LoadIsolationForest(dir + "/m.json"); err == nil {
		t.Fatal("feature-count mismatch must be rejected")
	}
}

func TestAvgPathLength(t *testing.T) {
	if avgPathLength(1) != 0 || avgPathLength(2) != 1 {
		t.Fatal("base cases")
	}
	if c := avgPathLength(256); math.Abs(c-10.2448) > 1e-3 {
		t.Fatalf("c(256) = %f", c)
	}
}

func login(user string, ts time.Time, country string, lat, lon float64) *event.Event {
	return &event.Event{Time: ts, Category: event.Auth, User: user, Outcome: "success",
		Fields: event.Fields{"geo.country": country, "geo.lat": f(lat), "geo.lon": f(lon)}}
}

func f(v float64) string { b, _ := json.Marshal(v); return string(b) }

func states(t *testing.T) map[string]State {
	mr := miniredis.RunT(t)
	return map[string]State{"memory": NewMemState(), "redis": NewRedisState(redis.NewClient(&redis.Options{Addr: mr.Addr()}))}
}

func has(fs []Finding, id string) bool {
	for _, x := range fs {
		if x.Detector == id {
			return true
		}
	}
	return false
}

func TestImpossibleTravel(t *testing.T) {
	for name, st := range states(t) {
		t.Run(name, func(t *testing.T) {
			d := NewDetectors(st, nil)
			ctx := context.Background()
			t0 := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
			if fs, _ := d.Observe(ctx, login("amy", t0, "US", 37.77, -122.42)); has(fs, "anomaly-impossible-travel") {
				t.Fatal("first login cannot be impossible travel")
			}
			fs, _ := d.Observe(ctx, login("amy", t0.Add(25*time.Minute), "AU", -33.87, 151.21))
			if !has(fs, "anomaly-impossible-travel") {
				t.Fatal("SF to Sydney in 25 minutes should fire")
			}
			// a normal commute does not
			fs, _ = d.Observe(ctx, login("bea", t0, "US", 40.71, -74.0))
			_ = fs
			fs, _ = d.Observe(ctx, login("bea", t0.Add(5*time.Hour), "US", 42.36, -71.06))
			if has(fs, "anomaly-impossible-travel") {
				t.Fatal("NYC to Boston in 5 hours is plausible")
			}
		})
	}
}

func TestTravelIgnoresOutOfOrderEvents(t *testing.T) {
	d := NewDetectors(NewMemState(), nil)
	ctx := context.Background()
	t0 := time.Date(2026, 3, 2, 10, 0, 0, 0, time.UTC)
	_, _ = d.Observe(ctx, login("cal", t0, "US", 37.77, -122.42))
	fs, _ := d.Observe(ctx, login("cal", t0.Add(-time.Hour), "DE", 52.5, 13.4))
	if has(fs, "anomaly-impossible-travel") {
		t.Fatal("an older event arriving late must not be compared as if it were newer")
	}
}

func TestLoginHourNeedsBaselineThenFires(t *testing.T) {
	d := NewDetectors(NewMemState(), nil)
	ctx := context.Background()
	day := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	night := day.Add(3*time.Hour + 10*time.Minute)
	if fs, _ := d.Observe(ctx, login("dan", night, "US", 0, 0)); has(fs, "anomaly-login-hour") {
		t.Fatal("no baseline yet; must not fire")
	}
	d2 := NewDetectors(NewMemState(), nil)
	for i := 0; i < 30; i++ {
		ts := day.Add(time.Duration(i/3)*24*time.Hour + time.Duration(9+i%3*3)*time.Hour)
		_, _ = d2.Observe(ctx, login("dan", ts, "US", 0, 0))
	}
	fs, _ := d2.Observe(ctx, login("dan", day.Add(11*24*time.Hour+3*time.Hour), "US", 0, 0))
	if !has(fs, "anomaly-login-hour") {
		t.Fatal("03:00 login for a 09:00-15:00 user should fire")
	}
	fs, _ = d2.Observe(ctx, login("dan", day.Add(12*24*time.Hour+10*time.Hour), "US", 0, 0))
	if has(fs, "anomaly-login-hour") {
		t.Fatal("10:00 is within the usual window")
	}
}

func flow(host string, bytes int64) *event.Event {
	return &event.Event{Category: event.Network, Host: host, DstIP: "198.51.100.10", DstPort: 443, Bytes: bytes,
		Fields: event.Fields{"bytes_in": "1000", "duration_ms": "100"}}
}

func TestEgressBaseline(t *testing.T) {
	d := NewDetectors(NewMemState(), nil)
	ctx := context.Background()
	for i := 0; i < 60; i++ {
		_, _ = d.Observe(ctx, flow("ws-1", int64(5000+(i%10)*700)))
	}
	fs, _ := d.Observe(ctx, flow("ws-1", 3_000_000_000))
	if !has(fs, "anomaly-egress") {
		t.Fatal("3 GB from a host that sends ~8 KB should fire")
	}
	// the outlier must not have been absorbed into the baseline
	fs, _ = d.Observe(ctx, flow("ws-1", 3_000_000_000))
	if !has(fs, "anomaly-egress") {
		t.Fatal("baseline was poisoned by the first outlier")
	}
	if fs, _ := d.Observe(ctx, flow("ws-2", 3_000_000_000)); has(fs, "anomaly-egress") {
		t.Fatal("a host with no history must not fire")
	}
}

func TestInternalFlowsIgnored(t *testing.T) {
	d := NewDetectors(NewMemState(), nil)
	e := flow("ws-1", 9_000_000_000)
	e.DstIP = "10.0.0.5"
	if fs, _ := d.Observe(context.Background(), e); len(fs) != 0 {
		t.Fatal("internal flows are out of scope for egress detectors")
	}
}

func TestHaversine(t *testing.T) {
	if km := haversine(37.77, -122.42, -33.87, 151.21); math.Abs(km-11950) > 100 {
		t.Fatalf("SF-Sydney %.0f km", km)
	}
}

func TestCachedStateFlushesAndInvalidates(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	ctx := context.Background()
	c := NewCachedState(rdb, 100)
	_ = c.Set(ctx, "k", []byte("v1"), time.Hour)
	if mr.Exists("an:k") {
		t.Fatal("write should be buffered until Flush")
	}
	if b, _ := c.Get(ctx, "k"); string(b) != "v1" {
		t.Fatal("cache must serve its own buffered write")
	}
	if err := c.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if v, _ := mr.Get("an:k"); v != "v1" {
		t.Fatal("flush did not reach redis")
	}
	// another worker updates redis; after invalidation we must see it
	_ = mr.Set("an:k", "v2")
	if b, _ := c.Get(ctx, "k"); string(b) != "v1" {
		t.Fatal("expected cached value before invalidation")
	}
	_ = c.Invalidate(ctx)
	if b, _ := c.Get(ctx, "k"); string(b) != "v2" {
		t.Fatal("invalidate must drop cached values")
	}
}

func TestCachedStateRetriesFailedFlush(t *testing.T) {
	mr := miniredis.RunT(t)
	rdb := redis.NewClient(&redis.Options{Addr: mr.Addr()})
	ctx := context.Background()
	c := NewCachedState(rdb, 100)
	_ = c.Set(ctx, "k", []byte("v"), time.Hour)
	mr.SetError("down")
	if err := c.Flush(ctx); err == nil {
		t.Fatal("flush should report the redis error")
	}
	mr.SetError("")
	if err := c.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if v, _ := mr.Get("an:k"); v != "v" {
		t.Fatal("failed writes must be retried on the next flush")
	}
}
