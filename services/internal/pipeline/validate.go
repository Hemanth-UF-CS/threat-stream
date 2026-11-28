package pipeline

import (
	"sort"
	"strings"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/gen"
)

// ScenarioResult reports whether each injected run of a scenario was caught
// by its expected detection.
type ScenarioResult struct {
	Scenario  string   `json:"scenario"`
	Technique string   `json:"technique"`
	Expect    string   `json:"expected_rule"`
	Runs      int      `json:"runs"`
	Detected  int      `json:"detected"`
	AlsoFired []string `json:"also_fired,omitempty"` // other rules that fired on this scenario's events
}

type ValidationReport struct {
	Scenarios       []ScenarioResult `json:"scenarios"`
	ScenariosPassed int              `json:"scenarios_passed"` // every run detected
	BenignEvents    int              `json:"benign_events"`
	FalsePositives  int              `json:"false_positive_alerts"` // alerts triggered by unlabelled events
	FPByRule        map[string]int   `json:"false_positives_by_rule"`
	TotalAlerts     int              `json:"total_alerts"`
}

// Validate matches alerts back to the injection plan using the labels the
// generator stamped on scenario events (never visible to detection logic).
func Validate(alerts []Alert, plan []gen.Injection, benignEvents int) ValidationReport {
	byRun := map[string]map[string]bool{} // run -> rule ids that fired
	rep := ValidationReport{FPByRule: map[string]int{}, BenignEvents: benignEvents, TotalAlerts: len(alerts)}
	for _, a := range alerts {
		run := a.Labels["run"]
		if run == "" {
			rep.FalsePositives++
			rep.FPByRule[a.RuleID]++
			continue
		}
		if byRun[run] == nil {
			byRun[run] = map[string]bool{}
		}
		byRun[run][a.RuleID] = true
	}
	results := map[string]*ScenarioResult{}
	for _, inj := range plan {
		s := inj.Scenario
		r := results[s.Name]
		if r == nil {
			r = &ScenarioResult{Scenario: s.Name, Technique: s.Technique, Expect: s.Expect}
			results[s.Name] = r
		}
		r.Runs++
		run := inj.Events[0].Labels["run"]
		if byRun[run][s.Expect] {
			r.Detected++
		}
		for id := range byRun[run] {
			if id != s.Expect && !contains(r.AlsoFired, id) {
				r.AlsoFired = append(r.AlsoFired, id)
			}
		}
	}
	for _, r := range results {
		sort.Strings(r.AlsoFired)
		rep.Scenarios = append(rep.Scenarios, *r)
		if r.Detected == r.Runs {
			rep.ScenariosPassed++
		}
	}
	sort.Slice(rep.Scenarios, func(i, j int) bool { return rep.Scenarios[i].Scenario < rep.Scenarios[j].Scenario })
	return rep
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if strings.EqualFold(x, y) {
			return true
		}
	}
	return false
}
