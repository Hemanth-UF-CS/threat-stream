package event

import (
	"errors"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func valid() Event {
	return Event{Time: now.Add(-time.Minute), Category: Auth, Source: "okta", User: "Alice", SrcIP: "::ffff:10.0.0.1",
		Action: "LOGIN", Outcome: "Failure", Fields: Fields{"k": "v"}}
}

func TestNormalizeCanonicalises(t *testing.T) {
	e := valid()
	if err := e.Normalize(now); err != nil {
		t.Fatal(err)
	}
	if e.SrcIP != "10.0.0.1" || e.Action != "login" || e.Outcome != "failure" || e.ID == "" || !e.Ingested.Equal(now) {
		t.Fatalf("not normalised: %+v", e)
	}
}

func TestNormalizeRejects(t *testing.T) {
	cases := map[string]func(*Event){
		"unknown category": func(e *Event) { e.Category = "telepathy" },
		"no source":        func(e *Event) { e.Source = "" },
		"no time":          func(e *Event) { e.Time = time.Time{} },
		"future":           func(e *Event) { e.Time = now.Add(time.Hour) },
		"too old":          func(e *Event) { e.Time = now.Add(-60 * 24 * time.Hour) },
		"bad ip":           func(e *Event) { e.SrcIP = "999.1.1.1" },
		"bad port":         func(e *Event) { e.DstPort = 70000 },
		"negative bytes":   func(e *Event) { e.Bytes = -1 },
		"huge field":       func(e *Event) { e.Fields["x"] = strings.Repeat("a", MaxFieldBytes) },
		"too many fields": func(e *Event) {
			for i := 0; i <= MaxFields; i++ {
				e.Fields[string(rune('a'+i%26))+strings.Repeat("x", i)] = "v"
			}
		},
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			e := valid()
			mut(&e)
			if err := e.Normalize(now); !errors.Is(err, ErrInvalid) {
				t.Fatalf("want ErrInvalid, got %v", err)
			}
		})
	}
}

func TestOldEventsAllowedWhenReplayed(t *testing.T) {
	e := valid()
	e.Time = now.Add(-60 * 24 * time.Hour)
	e.Labels = map[string]string{"replay": "otrf"}
	if err := e.Normalize(now); err != nil {
		t.Fatalf("labelled replay should pass: %v", err)
	}
}

func TestIDIsContentHash(t *testing.T) {
	a, b := valid(), valid()
	if a.ComputeID() != b.ComputeID() {
		t.Fatal("same content must give the same id")
	}
	b.Fields["k"] = "w"
	if a.ComputeID() == b.ComputeID() {
		t.Fatal("different content must give different ids")
	}
	// field order must not matter
	c, d := valid(), valid()
	c.Fields = Fields{"a": "1", "b": "2"}
	d.Fields = Fields{"b": "2", "a": "1"}
	if c.ComputeID() != d.ComputeID() {
		t.Fatal("map order changed the id")
	}
}

func TestIDDoesNotDependOnIngestTime(t *testing.T) {
	a, b := valid(), valid()
	_ = a.Normalize(now)
	_ = b.Normalize(now.Add(time.Hour))
	if a.ID != b.ID {
		t.Fatal("a retried event ingested later must keep its id")
	}
}

func TestEntityKeyPrecedence(t *testing.T) {
	if k := (&Event{User: "Bob", Host: "h", SrcIP: "1.2.3.4"}).EntityKey(); k != "u:bob" {
		t.Fatal(k)
	}
	if k := (&Event{Host: "WS-1", SrcIP: "1.2.3.4"}).EntityKey(); k != "h:ws-1" {
		t.Fatal(k)
	}
	if k := (&Event{SrcIP: "1.2.3.4"}).EntityKey(); k != "ip:1.2.3.4" {
		t.Fatal(k)
	}
	if k := (&Event{}).EntityKey(); k != "none" {
		t.Fatal(k)
	}
}

func TestGetPrefersNativeFieldsThenAliases(t *testing.T) {
	e := Event{User: "core", Host: "h1", DstPort: 443, Fields: Fields{"User": "native"}}
	if v, _ := e.Get("User"); v != "native" {
		t.Fatal("native field should win")
	}
	if v, _ := e.Get("user.name"); v != "core" {
		t.Fatal("ECS alias")
	}
	if v, ok := e.Get("DestinationPort"); !ok || v != "443" {
		t.Fatal("port alias")
	}
	if _, ok := e.Get("nonexistent"); ok {
		t.Fatal("missing field reported present")
	}
	if _, ok := (&Event{}).Get("bytes"); ok {
		t.Fatal("zero bytes should read as absent")
	}
}

func TestSigmaSourceMapping(t *testing.T) {
	cases := []struct {
		e             Event
		cat, prod, sv string
	}{
		{Event{Category: Process, Source: "sysmon"}, "process_creation", "windows", ""},
		{Event{Category: Auth, Source: "windows-security"}, "authentication", "windows", "security"},
		{Event{Category: Cloud, Source: "cloudtrail"}, "", "aws", "cloudtrail"},
		{Event{Category: File, Source: "sysmon", Action: "rename"}, "file_rename", "windows", ""},
		{Event{Category: File, Source: "sysmon", Action: "create"}, "file_event", "windows", ""},
		{Event{Category: Network, Source: "zeek"}, "network_connection", "zeek", ""},
	}
	for _, c := range cases {
		cat, prod, sv := c.e.SigmaSource()
		if cat != c.cat || prod != c.prod || sv != c.sv {
			t.Errorf("%+v -> %s/%s/%s", c.e, cat, prod, sv)
		}
	}
}

func TestMarshalRoundTrip(t *testing.T) {
	e := valid()
	_ = e.Normalize(now)
	back, err := Unmarshal(e.Marshal())
	if err != nil || back.ID != e.ID || !back.Time.Equal(e.Time) || back.Fields["k"] != "v" {
		t.Fatalf("round trip: %+v %v", back, err)
	}
}
