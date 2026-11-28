package sigma

import "testing"

func TestRepositoryRulesCompile(t *testing.T) {
	rs, err := LoadDir("../../../rules")
	if err != nil {
		t.Fatal(err)
	}
	e, err := NewEngine(rs)
	if err != nil {
		t.Fatal(err)
	}
	alerting := 0
	for _, r := range append(e.Rules(), e.Correlations()...) {
		if e.Alerts(r) {
			alerting++
			if len(r.Techniques()) == 0 {
				t.Errorf("alerting rule %q has no ATT&CK technique tag", r.Title)
			}
		}
	}
	if alerting < 15 {
		t.Fatalf("expected at least 15 alerting rules, got %d", alerting)
	}
}
