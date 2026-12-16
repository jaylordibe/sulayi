package cli

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jaylordibe/sulayi/internal/httpx"
	"github.com/jaylordibe/sulayi/internal/redact"
	"github.com/jaylordibe/sulayi/internal/scope"
)

func trafficClient(t *testing.T, maxRequests int) (*httpx.Client, string, func() []httpx.AuditRecord) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	var port int
	parts := strings.Split(srv.URL, ":")
	if _, err := fmt.Sscanf(parts[len(parts)-1], "%d", &port); err != nil {
		t.Fatal(err)
	}
	pol, err := scope.New([]scope.Entry{{Host: "127.0.0.1", Ports: []int{port}}}, true)
	if err != nil {
		t.Fatal(err)
	}
	var (
		mu  sync.Mutex
		log []httpx.AuditRecord
	)
	c, err := httpx.New(httpx.Options{Policy: pol, Redactor: redact.New(), Timeout: 5 * time.Second,
		MaxRequests: maxRequests, Audit: func(r httpx.AuditRecord) error {
			mu.Lock()
			defer mu.Unlock()
			log = append(log, r)
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c, srv.URL, func() []httpx.AuditRecord {
		mu.Lock()
		defer mu.Unlock()
		return append([]httpx.AuditRecord(nil), log...)
	}
}

// What an engine asks for is logged as that engine's, and engines together use
// at most half the run's budget, so the native checks after them keep theirs.
// A request refused before it was sent costs the share nothing.
func TestEnginesUseHalfTheBudgetAndTheirRequestsAreAttributed(t *testing.T) {
	client, base, log := trafficClient(t, 10)
	tr := newEngineTraffic(client, 10)
	ctx := context.Background()

	tr.begin("nuclei", 0)
	for i := 0; i < 3; i++ {
		// Out of scope: refused, and not counted against the share.
		if _, err := tr.send(ctx, "GET", "http://elsewhere.test/", nil, nil); err == nil {
			t.Fatal("an out-of-scope request was sent")
		}
	}
	for i := 0; i < 5; i++ {
		if _, err := tr.send(ctx, "GET", base+fmt.Sprintf("/%d", i), nil, nil); err != nil {
			t.Fatalf("request %d within the share: %v", i, err)
		}
	}
	if tr.exhausted.Load() {
		t.Fatal("exhausted within the share")
	}
	_, err := tr.send(ctx, "GET", base+"/over", nil, nil)
	var notSent *httpx.ErrNotSent
	if !errors.As(err, &notSent) || !tr.exhausted.Load() {
		t.Fatalf("beyond the share: %v, exhausted %v", err, tr.exhausted.Load())
	}

	sent := 0
	for _, r := range log() {
		if r.Source != "engine:nuclei" {
			t.Errorf("%s %s was logged with source %q", r.Method, r.URL, r.Source)
		}
		if r.Outcome == "sent" {
			sent++
		}
	}
	if sent != 5 || client.Usage().Used != 5 {
		t.Errorf("sent %d, budget used %d; want 5 of 10, leaving 5 for native checks", sent, client.Usage().Used)
	}

	// The next engine starts clean but shares what is left of the share.
	tr.begin("zap", 0)
	if tr.exhausted.Load() {
		t.Error("a new engine inherited the previous one's exhaustion")
	}
	if _, err := tr.send(ctx, "GET", base+"/zap", nil, nil); err == nil || !tr.exhausted.Load() {
		t.Errorf("the engines' share was spent, yet ZAP's request was sent: %v", err)
	}
}

// The first engine cannot spend what the engines after it are owed: each gets
// an equal part of what is left, and what one leaves goes to the next. On
// Juice Shop, Nuclei spent the whole share and ZAP, after it, sent nothing.
func TestEachEngineGetsItsPartOfTheShare(t *testing.T) {
	client, base, log := trafficClient(t, 12)
	tr := newEngineTraffic(client, 12) // a share of 6
	ctx := context.Background()

	send := func(n int) (sent int) {
		for i := 0; i < n; i++ {
			if _, err := tr.send(ctx, "GET", base+fmt.Sprintf("/%d", i), nil, nil); err == nil {
				sent++
			}
		}
		return sent
	}
	tr.begin("nuclei", 2) // two more may run: a third of 6
	if got := send(10); got != 2 || !tr.exhausted.Load() {
		t.Fatalf("nuclei sent %d, want its 2", got)
	}
	tr.begin("zap", 1) // half of the 4 left
	if got := send(1); got != 1 || tr.exhausted.Load() {
		t.Fatalf("zap sent %d of 1", got)
	}
	tr.begin("schemathesis", 0) // all that is left: 6 - 2 - 1
	if got := send(10); got != 3 {
		t.Fatalf("schemathesis sent %d, want the 3 left", got)
	}
	if used := client.Usage().Used; used != 6 {
		t.Errorf("engines used %d, want their share of 6", used)
	}
	bySource := map[string]int{}
	for _, r := range log() {
		if r.Outcome == "sent" {
			bySource[r.Source]++
		}
	}
	if bySource["engine:nuclei"] != 2 || bySource["engine:zap"] != 1 || bySource["engine:schemathesis"] != 3 {
		t.Errorf("sent by engine: %v", bySource)
	}
}
