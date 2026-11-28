package store

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/mitre"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/pipeline"
)

// Integration tests against a real ClickHouse; set TS_TEST_CLICKHOUSE=host:9000.
func db(t *testing.T) *ClickHouse {
	t.Helper()
	addr := os.Getenv("TS_TEST_CLICKHOUSE")
	if addr == "" {
		t.Skip("TS_TEST_CLICKHOUSE not set")
	}
	c, err := Open(context.Background(), addr, "ts_test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func ev(user string, i int) *event.Event {
	e := &event.Event{Time: time.Now().UTC().Add(-time.Duration(i) * time.Second), Category: event.Auth, Source: "okta",
		User: user, Outcome: "failure", Fields: event.Fields{"n": string(rune('a' + i%26))}, Labels: map[string]string{}}
	_ = e.Normalize(time.Now())
	return e
}

func TestInsertDedupAndMissing(t *testing.T) {
	c := db(t)
	ctx := context.Background()
	user := "store-" + time.Now().Format("150405.000")
	var evs []*event.Event
	for i := 0; i < 50; i++ {
		evs = append(evs, ev(user, i))
	}
	if err := c.InsertEvents(ctx, evs); err != nil {
		t.Fatal(err)
	}
	if err := c.InsertEvents(ctx, evs[:10]); err != nil { // redelivered batch
		t.Fatal(err)
	}
	ids := []string{"does-not-exist"}
	for _, e := range evs {
		ids = append(ids, e.ID)
	}
	missing, err := c.MissingEventIDs(ctx, ids)
	if err != nil || len(missing) != 1 || missing[0] != "does-not-exist" {
		t.Fatalf("missing %v %v", missing, err)
	}
	got, err := c.EventsByID(ctx, ids[1:4])
	if err != nil || len(got) != 3 {
		t.Fatalf("by id: %d %v (FINAL must collapse the duplicate rows)", len(got), err)
	}
	around, err := c.EventsAround(ctx, user, "", time.Now(), time.Hour, 100)
	if err != nil || len(around) != 50 {
		t.Fatalf("around: %d %v", len(around), err)
	}
}

func TestAlertsRoundTripAndFilters(t *testing.T) {
	c := db(t)
	ctx := context.Background()
	id := "a-" + time.Now().Format("150405.000000")
	a := pipeline.Alert{ID: id, RuleID: "ts-test", Title: "t", Level: "critical", Kind: "sigma",
		Techniques: []mitre.Technique{mitre.Lookup("T1490")}, Tactics: []string{"impact"}, Entity: "host=x", Host: "x",
		EventTime: time.Now().UTC(), IngestedAt: time.Now().UTC(), CreatedAt: time.Now().UTC(), EventIDs: []string{"e1"}, Count: 1}
	if err := c.InsertAlerts(ctx, []pipeline.Alert{a, a}); err != nil {
		t.Fatal(err)
	}
	got, err := c.Alert(ctx, id)
	if err != nil || got == nil || got.Techniques[0].Name != "Inhibit System Recovery" {
		t.Fatalf("%+v %v", got, err)
	}
	list, err := c.Alerts(ctx, AlertQuery{Since: time.Now().Add(-time.Hour), Technique: "T1490", RuleID: "ts-test"})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, x := range list {
		if x.ID == id {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("duplicate alert rows visible: %d", n)
	}
	if st, err := c.Stats(ctx, time.Now().Add(-time.Hour)); err != nil || st.AlertsByLevel["critical"] == 0 {
		t.Fatalf("stats %+v %v", st, err)
	}
}
