package ingest

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

type fakeProducer struct {
	mu    sync.Mutex
	recs  []*kgo.Record
	err   error
	block chan struct{}
}

func (f *fakeProducer) ProduceSync(_ context.Context, rs ...*kgo.Record) kgo.ProduceResults {
	if f.block != nil {
		<-f.block
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make(kgo.ProduceResults, len(rs))
	for i, r := range rs {
		out[i] = kgo.ProduceResult{Record: r, Err: f.err}
		if f.err == nil {
			f.recs = append(f.recs, r)
		}
	}
	return out
}

var now = time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

func server(p Producer) *Server {
	s := New(p, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	s.Now = func() time.Time { return now }
	return s
}

const line = `{"ts":"2026-06-01T11:59:00Z","category":"authentication","source":"okta","user":"alice","outcome":"failure"}`

func post(s *Server, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/v1/events?return_ids=1", strings.NewReader(body))
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestAcceptsNDJSONAndKeysByEntity(t *testing.T) {
	p := &fakeProducer{}
	w := post(server(p), line+"\n"+strings.Replace(line, "alice", "bob", 1)+"\n")
	if w.Code != http.StatusAccepted {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if len(p.recs) != 2 || string(p.recs[0].Key) != "u:alice" || string(p.recs[1].Key) != "u:bob" {
		t.Fatalf("records %+v", p.recs)
	}
	var r response
	_ = json.Unmarshal(w.Body.Bytes(), &r)
	if r.Accepted != 2 || len(r.IDs) != 2 {
		t.Fatalf("resp %+v", r)
	}
}

func TestAcceptsJSONArray(t *testing.T) {
	p := &fakeProducer{}
	if w := post(server(p), "["+line+","+line+"]"); w.Code != http.StatusAccepted || len(p.recs) != 2 {
		t.Fatalf("%d %d", w.Code, len(p.recs))
	}
}

func TestPartialRejectionReportsLines(t *testing.T) {
	p := &fakeProducer{}
	w := post(server(p), line+"\n{not json\n"+strings.Replace(line, "okta", "", 1)+"\n")
	var r response
	_ = json.Unmarshal(w.Body.Bytes(), &r)
	if w.Code != http.StatusAccepted || r.Accepted != 1 || len(r.Rejected) != 2 {
		t.Fatalf("%d %+v", w.Code, r)
	}
	if r.Rejected[0].Line != 2 || r.Rejected[1].Line != 3 {
		t.Fatalf("line numbers %+v", r.Rejected)
	}
}

func TestOversizedNDJSONLineDoesNotTruncateBatch(t *testing.T) {
	p := &fakeProducer{}
	bob := strings.Replace(line, "alice", "bob", 1)
	invalid := strings.Replace(line, "okta", "", 1)
	body := line + "\r\n" + strings.Repeat("x", (1<<20)+1) + "\n\n" + invalid + "\n" + bob
	w := post(server(p), body)

	var r response
	if err := json.Unmarshal(w.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if w.Code != http.StatusAccepted || r.Accepted != 2 || len(r.IDs) != 2 || len(r.Rejected) != 2 {
		t.Fatalf("status %d, response %+v", w.Code, r)
	}
	if r.Rejected[0].Line != 2 || r.Rejected[1].Line != 4 {
		t.Fatalf("wrong rejection line numbers: %+v", r.Rejected)
	}
	if len(p.recs) != 2 || string(p.recs[0].Key) != "u:alice" || string(p.recs[1].Key) != "u:bob" {
		t.Fatalf("expected both valid records, produced %d", len(p.recs))
	}
}

func TestAllInvalidIs400(t *testing.T) {
	if w := post(server(&fakeProducer{}), "{bad\n"); w.Code != http.StatusBadRequest {
		t.Fatal(w.Code)
	}
}

func TestKafkaFailureIsNotAcknowledged(t *testing.T) {
	p := &fakeProducer{err: errors.New("broker down")}
	if w := post(server(p), line); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("a failed produce must not return 202, got %d", w.Code)
	}
}

func TestSaturationSheds(t *testing.T) {
	p := &fakeProducer{block: make(chan struct{})}
	s := server(p)
	s.sem = make(chan struct{}, 1)
	done := make(chan struct{})
	go func() { post(s, line); close(done) }()
	time.Sleep(50 * time.Millisecond)
	w := post(s, line)
	close(p.block)
	<-done
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") == "" {
		t.Fatalf("want 429 with Retry-After, got %d", w.Code)
	}
}

func TestRetrySameEventSameID(t *testing.T) {
	p := &fakeProducer{}
	var a, b response
	_ = json.Unmarshal(post(server(p), line).Body.Bytes(), &a)
	_ = json.Unmarshal(post(server(p), line).Body.Bytes(), &b)
	if a.IDs[0] != b.IDs[0] {
		t.Fatal("a client retry must produce the same event id")
	}
}

func TestMethodAndSize(t *testing.T) {
	s := server(&fakeProducer{})
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("GET", "/v1/events", nil))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatal(w.Code)
	}
	s.MaxBody = 100
	if w := post(s, strings.Repeat(line+"\n", 10)); w.Code != http.StatusRequestEntityTooLarge {
		t.Fatal(w.Code)
	}
}
