package pipeline

import (
	"context"
	"sort"
	"testing"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/anomaly"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/correlate"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/gen"
)

func build(t *testing.T) *Processor {
	t.Helper()
	p, err := Build(Options{RulesDir: "../../../rules", ForestPath: "../../../ml/models/iforest.json",
		Correlation: correlate.NewMemory(), AnomalyState: anomaly.NewMemState()})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func run(t *testing.T, p *Processor, evs []event.Event) []Alert {
	t.Helper()
	var all []Alert
	for i := range evs {
		e := &evs[i]
		if err := e.Normalize(e.Time.Add(time.Minute)); err != nil {
			t.Fatalf("event %d: %v", i, err)
		}
		as, err := p.Process(context.Background(), e)
		if err != nil {
			t.Fatal(err)
		}
		all = append(all, as...)
	}
	return all
}

// TestScenarioValidation is the end-to-end detection check: a week of login
// history, three hours of benign background, every scenario injected twice.
// Every scenario must be detected by its expected rule on every run, and
// benign traffic may raise only a bounded number of alerts.
func TestScenarioValidation(t *testing.T) {
	start := time.Date(2026, 3, 9, 8, 0, 0, 0, time.UTC)
	org := gen.NewOrg(42, 200, 100, start)
	history := org.History(7)
	benign := org.Stream(60_000, 3*time.Hour)
	attacks, plan := org.Inject(2, 3*time.Hour)
	stream := append(append([]event.Event{}, benign...), attacks...)
	sort.SliceStable(stream, func(i, j int) bool { return stream[i].Time.Before(stream[j].Time) })

	p := build(t)
	_ = run(t, p, history)
	alerts := run(t, p, stream)
	rep := Validate(alerts, plan, len(benign))

	for _, s := range rep.Scenarios {
		if s.Detected != s.Runs {
			t.Errorf("%-24s detected %d/%d by %s (also fired: %v)", s.Scenario, s.Detected, s.Runs, s.Expect, s.AlsoFired)
		}
	}
	if len(rep.Scenarios) < 15 {
		t.Fatalf("only %d scenarios ran", len(rep.Scenarios))
	}
	t.Logf("scenarios passed %d/%d, alerts %d, false positives %d on %d benign events: %v",
		rep.ScenariosPassed, len(rep.Scenarios), rep.TotalAlerts, rep.FalsePositives, rep.BenignEvents, rep.FPByRule)
	if rate := float64(rep.FalsePositives) / float64(rep.BenignEvents); rate > 0.0005 {
		t.Errorf("false-positive alert rate %.5f per benign event exceeds 0.05%%: %v", rate, rep.FPByRule)
	}
}

func TestBenignOnlyProducesFewAlerts(t *testing.T) {
	start := time.Date(2026, 4, 6, 8, 0, 0, 0, time.UTC)
	org := gen.NewOrg(7, 200, 100, start)
	p := build(t)
	_ = run(t, p, org.History(7))
	benign := org.Stream(40_000, 2*time.Hour)
	alerts := run(t, p, benign)
	byRule := map[string]int{}
	for _, a := range alerts {
		byRule[a.RuleID]++
	}
	if len(alerts) > 20 {
		t.Fatalf("%d alerts on purely benign traffic: %v", len(alerts), byRule)
	}
}

func TestAlertsCarryAttackMapping(t *testing.T) {
	p := build(t)
	e := event.Event{Time: time.Now().Add(-time.Minute), Category: event.Process, Source: "sysmon", Host: "ws-1", User: "u",
		Action: "process_start", Fields: event.Fields{"Image": `C:\Windows\System32\vssadmin.exe`,
			"CommandLine": "vssadmin delete shadows /all /quiet"}}
	as := run(t, p, []event.Event{e})
	if len(as) != 1 {
		t.Fatalf("alerts %v", as)
	}
	a := as[0]
	if a.RuleID != "ts-shadow-copy-delete" || a.Techniques[0].ID != "T1490" || a.Tactics[0] != "impact" || a.Level != "critical" {
		t.Fatalf("alert %+v", a)
	}
	if len(a.EventIDs) != 1 || a.EventIDs[0] != e.ComputeID() {
		t.Fatal("alert must reference its evidence event")
	}
}

func TestRepeatedSigmaHitsAreSuppressed(t *testing.T) {
	p := build(t)
	var evs []event.Event
	base := time.Now().Add(-time.Hour)
	for i := 0; i < 10; i++ {
		evs = append(evs, event.Event{Time: base.Add(time.Duration(i) * time.Second), Category: event.Process, Source: "sysmon",
			Host: "ws-2", User: "v", Action: "process_start", Fields: event.Fields{"Image": `C:\Windows\System32\vssadmin.exe`,
				"CommandLine": "vssadmin delete shadows /all /quiet", "n": string(rune('a' + i))}})
	}
	if as := run(t, p, evs); len(as) != 1 {
		t.Fatalf("10 identical hits on one entity in 10 s should be 1 alert, got %d", len(as))
	}
}

func TestReprocessingIsIdempotent(t *testing.T) {
	// The same event processed twice (worker crashed after alerting, before
	// committing) must produce the same alert id so the store dedupes it.
	e := event.Event{Time: time.Now().Add(-time.Minute), Category: event.Process, Source: "sysmon", Host: "ws-3", User: "w",
		Action: "process_start", Fields: event.Fields{"Image": `C:\x\m.exe`, "CommandLine": "m.exe sekurlsa::logonpasswords"}}
	a1 := run(t, build(t), []event.Event{e})
	a2 := run(t, build(t), []event.Event{e})
	if len(a1) == 0 || len(a2) == 0 || a1[0].ID != a2[0].ID {
		t.Fatalf("ids differ across reprocessing: %v vs %v", a1, a2)
	}
}

func TestRedeliveredEventReEmitsSuppressedAlert(t *testing.T) {
	// Crash between "suppression recorded" and "alert published": on
	// redelivery the same event must alert again (same id), not be
	// swallowed by its own suppression record.
	p := build(t)
	e := event.Event{Time: time.Now().Add(-time.Minute), Category: event.Process, Source: "sysmon", Host: "ws-4", User: "x",
		Action: "process_start", Fields: event.Fields{"Image": `C:\Windows\System32\vssadmin.exe`,
			"CommandLine": "vssadmin delete shadows /all"}}
	first := run(t, p, []event.Event{e})
	again := run(t, p, []event.Event{e})
	if len(first) != 1 || len(again) != 1 || first[0].ID != again[0].ID {
		t.Fatalf("redelivery: first %d again %d", len(first), len(again))
	}
}
