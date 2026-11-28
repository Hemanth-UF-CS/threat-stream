package gen

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

var start = time.Date(2026, 3, 9, 8, 0, 0, 0, time.UTC)

func TestDeterministic(t *testing.T) {
	a := NewOrg(5, 50, 20, start).Stream(500, time.Hour)
	b := NewOrg(5, 50, 20, start).Stream(500, time.Hour)
	for i := range a {
		if a[i].ComputeID() != b[i].ComputeID() {
			t.Fatal("same seed must generate the same stream")
		}
	}
}

func TestOnlySafeAddresses(t *testing.T) {
	// external addresses must come from documentation/benchmark ranges
	safe := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("198.18.0.0/15")}
	org := NewOrg(1, 100, 40, start)
	evs := org.Stream(5000, time.Hour)
	inj, _ := org.Inject(1, time.Hour)
	for _, e := range append(evs, inj...) {
		for _, ip := range []string{e.SrcIP, e.DstIP} {
			if ip == "" {
				continue
			}
			a := netip.MustParseAddr(ip)
			ok := false
			for _, p := range safe {
				ok = ok || p.Contains(a)
			}
			if !ok {
				t.Fatalf("generated non-documentation address %s", ip)
			}
		}
		for _, k := range []string{"query", "CommandLine"} {
			if v := e.Fields[k]; strings.Contains(v, "http") && !strings.Contains(v, "198.51.100.") {
				t.Fatalf("URL outside test ranges: %s", v)
			}
		}
	}
}

func TestBenignLoginsHappenAtWork(t *testing.T) {
	org := NewOrg(3, 200, 50, start)
	byName := map[string]user{}
	for _, u := range org.users {
		byName[u.name] = u
	}
	for _, e := range org.Stream(20000, 3*time.Hour) {
		if e.Category != "authentication" {
			continue
		}
		u := byName[e.User]
		if (e.Time.UTC().Hour()-u.startHour+24)%24 >= 9 {
			t.Fatalf("%s logged in at %s outside their day starting %02d:00", u.name, e.Time.Format("15:04"), u.startHour)
		}
	}
}

func TestEveryScenarioLabelled(t *testing.T) {
	_, plan := NewOrg(9, 200, 50, start).Inject(2, time.Hour)
	if len(plan) != 2*len(Scenarios) {
		t.Fatalf("plan %d", len(plan))
	}
	runs := map[string]bool{}
	for _, inj := range plan {
		for _, e := range inj.Events {
			if e.Labels["scenario"] != inj.Scenario.Name || e.Labels["run"] == "" {
				t.Fatalf("unlabelled scenario event %+v", e.Labels)
			}
			runs[e.Labels["run"]] = true
		}
	}
	if len(runs) != len(plan) {
		t.Fatal("run labels must be unique per injection")
	}
}

func TestOffHoursVictimsAreOffHoursAndDistinct(t *testing.T) {
	org := NewOrg(11, 500, 50, start)
	_, plan := org.Inject(3, 3*time.Hour)
	seen := map[string]bool{}
	for _, inj := range plan {
		if inj.Scenario.Name != "off_hours_login" {
			continue
		}
		if seen[inj.Victim] {
			t.Fatal("victim reused")
		}
		seen[inj.Victim] = true
		for _, u := range org.users {
			if u.name == inj.Victim && (inj.At.UTC().Hour()-u.startHour+27)%24 < 15 {
				t.Fatalf("%s at %s is within 3h of their working day", u.name, inj.At.Format("15:04"))
			}
		}
	}
	if len(seen) != 3 {
		t.Fatalf("victims %v", seen)
	}
}
