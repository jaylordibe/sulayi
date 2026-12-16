package httpx

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A target under strain is given room, and a target that is failing is left
// alone. An assessment that keeps sending at full rate to an application that
// answers 429 or 503 harms it, and every response it then receives is a
// rate-limit or an outage rather than the application's behaviour.
const (
	// maxPause bounds one pause, whatever Retry-After asks for: a target that
	// asks for longer is better treated as failing than waited on.
	maxPause = 60 * time.Second
	// firstBackoff is the pause after a 429 or 503 with no usable Retry-After;
	// it doubles while they continue and resets on any other response.
	firstBackoff = time.Second
	// healthWindow responses are kept per origin; once at least healthMinimum
	// have been seen, half of them being server errors or connection failures
	// stops all further requests to that origin.
	healthWindow  = 50
	healthMinimum = 20
)

// health is one origin's recent behaviour. Time is the process's real clock,
// not the client's injected one: a pause is a real wait, and a fixed test
// clock would make it endless.
type health struct {
	mu          sync.Mutex
	pausedUntil time.Time
	backoff     time.Duration
	failed      [healthWindow]bool
	seen        int
	next        int
	failures    int
	halted      string
	// erroredRoutes are the paths that have answered with a 500-class status
	// other than a gateway error. Only a route's first such answer counts as a
	// failure: one route rejecting malformed input with a 500, which is how
	// many applications handle a bad parameter, is the application's error
	// handling and not the target falling over, while 500s spread across
	// many routes are.
	erroredRoutes map[string]bool
}

// maxErroredRoutes bounds erroredRoutes; past it, every 500 counts.
const maxErroredRoutes = 4096

// healthOf returns the record for rawURL's origin.
func (c *Client) healthOf(rawURL string) *health {
	key := rawURL
	if u, err := url.Parse(rawURL); err == nil {
		key = strings.ToLower(u.Scheme + "://" + u.Host)
	}
	c.healthMu.Lock()
	defer c.healthMu.Unlock()
	if c.health == nil {
		c.health = map[string]*health{}
	}
	h, ok := c.health[key]
	if !ok {
		h = &health{}
		c.health[key] = h
	}
	return h
}

// Halted reports why requests to an origin were stopped because the target was
// failing, or "" when none were.
func (c *Client) Halted() string {
	c.healthMu.Lock()
	defer c.healthMu.Unlock()
	for origin, h := range c.health {
		h.mu.Lock()
		reason := h.halted
		h.mu.Unlock()
		if reason != "" {
			return origin + " " + reason
		}
	}
	return ""
}

// haltedReason is the reason this origin was stopped, or "".
func (h *health) haltedReason() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.halted
}

// wait blocks while the origin has asked for a pause.
func (h *health) wait(ctx context.Context) error {
	for {
		h.mu.Lock()
		d := time.Until(h.pausedUntil)
		h.mu.Unlock()
		if d <= 0 {
			return nil
		}
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

// observe records one response, or a connection failure when resp is nil.
func (h *health) observe(resp *http.Response) {
	h.mu.Lock()
	defer h.mu.Unlock()

	failed := h.isFailure(resp)
	if h.seen == healthWindow && h.failed[h.next] {
		h.failures--
	}
	h.failed[h.next] = failed
	if failed {
		h.failures++
	}
	h.next = (h.next + 1) % healthWindow
	if h.seen < healthWindow {
		h.seen++
	}
	if h.halted == "" && h.seen >= healthMinimum && 2*h.failures >= h.seen {
		h.halted = fmt.Sprintf("was failing: %d of its last %d responses were connection failures, "+
			"gateway errors or server errors across its routes, so no further request was sent to it",
			h.failures, h.seen)
	}

	if resp == nil || (resp.StatusCode != http.StatusTooManyRequests &&
		resp.StatusCode != http.StatusServiceUnavailable) {
		h.backoff = 0
		return
	}
	pause, ok := retryAfter(resp.Header.Get("Retry-After"), time.Now())
	if !ok {
		if h.backoff == 0 {
			h.backoff = firstBackoff
		} else {
			h.backoff *= 2
		}
		pause = h.backoff
	}
	if pause > maxPause {
		pause = maxPause
	}
	if until := time.Now().Add(pause); until.After(h.pausedUntil) {
		h.pausedUntil = until
	}
}

// retryAfter reads a Retry-After value: delay-seconds or an HTTP-date.
func retryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.Atoi(v); err == nil {
		if secs < 0 {
			return 0, false
		}
		if secs > int(maxPause/time.Second) {
			return maxPause, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := t.Sub(now); d > 0 {
			return d, true
		}
		return 0, true
	}
	return 0, false
}

// isFailure reports whether a response is evidence that the target is
// failing. The caller holds h.mu.
func (h *health) isFailure(resp *http.Response) bool {
	switch {
	case resp == nil:
		return true
	case resp.StatusCode == http.StatusBadGateway, resp.StatusCode == http.StatusServiceUnavailable,
		resp.StatusCode == http.StatusGatewayTimeout:
		return true
	case resp.StatusCode < 500:
		return false
	}
	route := ""
	if resp.Request != nil && resp.Request.URL != nil {
		route = resp.Request.Method + " " + resp.Request.URL.Path
	}
	if h.erroredRoutes == nil {
		h.erroredRoutes = map[string]bool{}
	}
	if h.erroredRoutes[route] {
		return false
	}
	if len(h.erroredRoutes) < maxErroredRoutes {
		h.erroredRoutes[route] = true
	}
	return true
}
