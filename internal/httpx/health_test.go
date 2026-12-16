package httpx

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// arrivals records when each request reached the server.
type arrivals struct {
	mu    sync.Mutex
	times []time.Time
}

func (a *arrivals) add() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.times = append(a.times, time.Now())
	return len(a.times)
}

func (a *arrivals) gap(i, j int) time.Duration {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.times[j].Sub(a.times[i])
}

// A target that answers 429 with Retry-After is not sent anything else until
// the time it asked for has passed.
func TestRetryAfterIsHonoured(t *testing.T) {
	var seen arrivals
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen.add() == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := newClient(t, loopbackPolicy(t, portOf(t, srv.URL)), nil)

	for i := 0; i < 2; i++ {
		if _, err := c.Do(context.Background(), Request{Method: "GET", URL: srv.URL + "/"}); err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
	}
	if gap := seen.gap(0, 1); gap < time.Second {
		t.Errorf("the second request arrived %v after a 429 asking for 1s", gap)
	}
}

// A 503 with no Retry-After pauses for the first backoff step.
func TestServiceUnavailableBacksOff(t *testing.T) {
	var seen arrivals
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if seen.add() == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := newClient(t, loopbackPolicy(t, portOf(t, srv.URL)), nil)

	for i := 0; i < 2; i++ {
		_, _ = c.Do(context.Background(), Request{Method: "GET", URL: srv.URL + "/"})
	}
	if gap := seen.gap(0, 1); gap < firstBackoff {
		t.Errorf("the second request arrived %v after a 503, want at least %v", gap, firstBackoff)
	}
}

// A target whose responses are mostly server errors is left alone: once the
// minimum sample is reached, nothing more is sent to it except restoration,
// and the client says why.
func TestAFailingTargetIsLeftAlone(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	c := newClient(t, loopbackPolicy(t, portOf(t, srv.URL)), nil)

	// Every route fails, as an application whose database is down does.
	for i := 0; i < healthMinimum+10; i++ {
		_, _ = c.Do(context.Background(), Request{Method: "GET", URL: fmt.Sprintf("%s/r%d", srv.URL, i)})
	}
	if n := hits.Load(); n != healthMinimum {
		t.Errorf("the target received %d requests, want %d: it should be left alone once it is failing",
			n, healthMinimum)
	}
	if got := c.Halted(); !strings.Contains(got, "was failing") {
		t.Errorf("Halted() = %q, want the reason", got)
	}
	_, err := c.Do(context.Background(), Request{Method: "GET", URL: srv.URL + "/"})
	var notSent *ErrNotSent
	if !errors.As(err, &notSent) {
		t.Errorf("error = %v, want ErrNotSent", err)
	}

	// Restoring a fixture is still attempted.
	before := hits.Load()
	_, _ = c.Do(Cleanup(context.Background()), Request{Method: "GET", URL: srv.URL + "/"})
	if hits.Load() != before+1 {
		t.Error("a restoration request was not sent to a failing target")
	}
}

// Occasional server errors do not stop a run.
func TestOccasionalErrorsDoNotStopTheRun(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1)%4 == 0 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := newClient(t, loopbackPolicy(t, portOf(t, srv.URL)), nil)
	for i := 0; i < healthWindow*2; i++ {
		_, _ = c.Do(context.Background(), Request{Method: "GET", URL: srv.URL + "/"})
	}
	if got := c.Halted(); got != "" {
		t.Errorf("a target with one error in four was treated as failing: %q", got)
	}
}

func TestRetryAfterParsing(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"2", 2 * time.Second, true},
		{"999999999999", maxPause, true},
		{"-1", 0, false},
		{"", 0, false},
		{"soon", 0, false},
		{now.Add(5 * time.Second).Format(http.TimeFormat), 5 * time.Second, true},
		{now.Add(-5 * time.Second).Format(http.TimeFormat), 0, true},
	} {
		got, ok := retryAfter(c.in, now)
		if got != c.want || ok != c.ok {
			t.Errorf("retryAfter(%q) = %v, %v; want %v, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}

// One route that answers malformed input with a 500, as crAPI's
// receive_report does, is the application's error handling: it does not stop
// the run, however often it is asked. Gateway errors still count every time.
func TestOneRouteRejectingInputWithA500DoesNotStopTheRun(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fragile" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	c := newClient(t, loopbackPolicy(t, portOf(t, srv.URL)), nil)
	for i := 0; i < healthWindow*2; i++ {
		path := "/ok"
		if i%2 == 0 {
			path = "/fragile"
		}
		_, _ = c.Do(context.Background(), Request{Method: "GET", URL: srv.URL + path + "?q=" + fmt.Sprint(i)})
	}
	if got := c.Halted(); got != "" {
		t.Errorf("one fragile route stopped the run: %q", got)
	}

	gw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer gw.Close()
	c = newClient(t, loopbackPolicy(t, portOf(t, gw.URL)), nil)
	for i := 0; i < healthMinimum; i++ {
		_, _ = c.Do(context.Background(), Request{Method: "GET", URL: gw.URL + "/same"})
	}
	if c.Halted() == "" {
		t.Error("a target answering every request with 502 was not treated as failing")
	}
}
