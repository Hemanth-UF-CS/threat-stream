package mitre

import (
	"testing"
)

func TestLookup(t *testing.T) {
	if tq := Lookup("t1110.003"); tq.Name != "Brute Force: Password Spraying" || tq.Tactics[0] != "credential_access" {
		t.Fatalf("%+v", tq)
	}
	// unknown sub-technique inherits from its parent
	if tq := Lookup("T1110.999"); tq.Name != "Brute Force" {
		t.Fatalf("%+v", tq)
	}
	if tq := Lookup("T9999"); tq.Name != "T9999" {
		t.Fatalf("unknown ids keep the id as name: %+v", tq)
	}
}

func TestCatalogueTacticsAreKnown(t *testing.T) {
	order := map[string]bool{}
	for _, t := range TacticOrder {
		order[t] = true
	}
	for _, tech := range All() {
		if len(tech.Tactics) == 0 {
			t.Errorf("%s has no tactic", tech.ID)
		}
		for _, ta := range tech.Tactics {
			if !order[ta] {
				t.Errorf("%s uses unknown tactic %q", tech.ID, ta)
			}
		}
	}
}
