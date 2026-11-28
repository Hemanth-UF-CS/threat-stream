package investigate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/Hemanth-UF-CS/threat-stream/services/internal/event"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/mitre"
	"github.com/Hemanth-UF-CS/threat-stream/services/internal/pipeline"
)

func fixture() (*pipeline.Alert, []event.Event) {
	t0 := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	var evs []event.Event
	for i := 0; i < 6; i++ {
		e := event.Event{Time: t0.Add(time.Duration(i) * time.Second), Category: event.Auth, Source: "okta", User: "alice",
			SrcIP: "203.0.113.9", Action: "login", Outcome: "failure"}
		e.ID = e.ComputeID()
		evs = append(evs, e)
	}
	ok := event.Event{Time: t0.Add(time.Minute), Category: event.Auth, Source: "okta", User: "alice", SrcIP: "203.0.113.9",
		Action: "login", Outcome: "success"}
	ok.ID = ok.ComputeID()
	evs = append(evs, ok)
	a := &pipeline.Alert{ID: "a1", RuleID: "ts-corr-bf-success", Title: "Successful login after a burst of failures",
		Level: "critical", Entity: "user=alice", Reason: "all of failure_burst, auth_success for user=alice within 10m",
		Techniques: []mitre.Technique{mitre.Lookup("T1110")}, EventIDs: []string{ok.ID}}
	return a, evs
}

func TestDeterministicReportCitesOnlyEvidence(t *testing.T) {
	a, evs := fixture()
	r := (&Investigator{}).Investigate(context.Background(), a, evs[6:], evs[:6])
	if r.Mode != "deterministic" || r.EvidenceSize != 7 {
		t.Fatalf("report %+v", r)
	}
	if len(r.Timeline) != 2 || !strings.HasPrefix(r.Timeline[0].Text, "6 x") {
		t.Fatalf("failures should be grouped: %+v", r.Timeline)
	}
	known := map[string]bool{}
	for _, e := range evs {
		known[e.ID] = true
	}
	for _, f := range append(r.Timeline, r.Assessment...) {
		for _, id := range f.Evidence {
			if !known[id] {
				t.Fatalf("cited unknown id %s", id)
			}
		}
	}
	if len(r.NextSteps) == 0 || !strings.Contains(r.Summary, "T1110") {
		t.Fatalf("summary/next steps missing: %+v", r)
	}
}

func fakeLLM(t *testing.T, answer string, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		msgs := req["messages"].([]any)
		if !strings.Contains(msgs[1].(map[string]any)["content"].(string), "E7:") {
			t.Error("evidence was not numbered into the prompt")
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": answer}}}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestLLMReportIsValidatedAgainstEvidence(t *testing.T) {
	a, evs := fixture()
	answer := `{"summary":"Six failed logins for alice from 203.0.113.9, then a success.",
	  "timeline":[{"text":"six failures","evidence":["E1","E6"]},{"text":"success","evidence":["E7"]},
	              {"text":"attacker exfiltrated data","evidence":["E99"]},{"text":"uncited guess","evidence":[]}],
	  "assessment":[{"text":"likely password guessing","evidence":["E7"]}],
	  "next_steps":["reset password"]}`
	srv := fakeLLM(t, answer, 200)
	r := (&Investigator{LLM: &LLM{URL: srv.URL, Model: "test-model"}}).Investigate(context.Background(), a, evs[6:], evs[:6])
	if r.Mode != "llm" || r.Model != "test-model" {
		t.Fatalf("mode %s note %s", r.Mode, r.Note)
	}
	if len(r.Timeline) != 2 || r.Dropped != 2 {
		t.Fatalf("hallucinated (E99) and uncited claims must be dropped: timeline=%d dropped=%d", len(r.Timeline), r.Dropped)
	}
	if r.Timeline[1].Evidence[0] != evs[6].ID {
		t.Fatal("E-numbers must resolve to real event ids")
	}
}

func TestLLMFailureFallsBack(t *testing.T) {
	a, evs := fixture()
	for name, srv := range map[string]*httptest.Server{
		"500":      fakeLLM(t, "", 500),
		"not json": fakeLLM(t, "Sure! Here's a summary...", 200),
		"all cited ids invalid": fakeLLM(t,
			`{"summary":"x","timeline":[{"text":"y","evidence":["E500"]}],"assessment":[],"next_steps":[]}`, 200),
	} {
		r := (&Investigator{LLM: &LLM{URL: srv.URL}}).Investigate(context.Background(), a, evs[6:], evs[:6])
		if r.Mode != "deterministic" || r.Note == "" {
			t.Errorf("%s: expected deterministic fallback with a note, got %s", name, r.Mode)
		}
	}
}

func TestEvidenceIsCapped(t *testing.T) {
	var many []event.Event
	for i := 0; i < 200; i++ {
		e := event.Event{Time: time.Unix(int64(i), 0), Category: event.DNS, Source: "zeek", Fields: event.Fields{"query": "x"}}
		e.ID = e.ComputeID()
		many = append(many, e)
	}
	if n := len(mergeEvidence(many[:5], many)); n != maxEvidence {
		t.Fatalf("merged %d", n)
	}
}
