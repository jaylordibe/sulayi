// Package httpx is the only way Sulayi reaches the network.
//
// It enforces the scope policy at two independent points, because neither is
// sufficient alone:
//
//  1. Before every request, on the URL. This runs before name resolution, so an
//     out-of-scope host generates no DNS traffic.
//  2. At dial time, on every resolved IP address, connecting only to an address
//     that was checked.
//
// The second gate is what closes the DNS-rebinding window: checking a hostname
// and then handing it to the standard dialer lets the name be resolved again,
// and the address connected to need not be the address that was checked.
//
// Three defaults that would silently defeat those gates are overridden:
//
//   - Proxy is nil. http.Transport defaults to ProxyFromEnvironment, and when
//     HTTP_PROXY is set the dialer is handed the proxy's address while the real
//     target travels inside CONNECT — so IP checking never happens at all. CI
//     runners frequently set these variables.
//   - Keep-alives are disabled. Transport reuses pooled connections without
//     calling the dialer, which would make "scope is checked per request" false
//     for every request after the first.
//   - FallbackDelay is negative, disabling Happy Eyeballs. Dual-stack racing can
//     connect to an address other than the one evaluated.
package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/redact"
	"github.com/jaylordibe/sulayi/internal/scope"
)

// ErrBodyTooLarge is returned when a response body exceeds the capture limit.
var ErrBodyTooLarge = errors.New("httpx: response body exceeded limit")

// ErrOutOfScope is returned when the scope policy refuses a request.
type ErrOutOfScope struct {
	Target string
	Reason string
}

func (e *ErrOutOfScope) Error() string {
	return fmt.Sprintf("httpx: out of scope: %s: %s", e.Target, e.Reason)
}

// Resolver looks up the addresses for a host. It is injectable so that scope
// behaviour — including DNS rebinding — can be tested without real DNS.
type Resolver func(ctx context.Context, host string) ([]netip.Addr, error)

// DialFunc opens a connection to a literal address. It is injectable so that a
// test can assert that no packet was sent.
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// Options configures a Client.
type Options struct {
	Policy   *scope.Policy
	Redactor *redact.Redactor
	// Timeout bounds a single request, including body capture.
	Timeout time.Duration
	// MaxBodyBytes bounds how much of a response body is read. A hostile target
	// can otherwise stream forever, or lie in Content-Length.
	MaxBodyBytes int64
	// MaxResponseHeaderBytes bounds response headers.
	MaxResponseHeaderBytes int64
	// UserAgent identifies Sulayi. Being identifiable is deliberate:
	// an assessment tool that disguises itself is harder to authorize and
	// harder to stop.
	UserAgent string
	// Resolver and Dial default to the standard library when nil.
	Resolver Resolver
	Dial     DialFunc
	// Now supplies the clock, injected so runs are reproducible.
	Now func() time.Time
	// RequestsPerSecond paces outbound requests. Zero means unpaced.
	//
	// Pacing belongs here rather than in the assessment loop: a single check
	// issues several requests, so limiting once per check would exceed the
	// configured rate by that factor. Getting rate limited matters because every
	// subsequent response then classifies as a denial, which reads as a clean
	// report.
	RequestsPerSecond float64
	// MaxRequests bounds every request this client sends. Zero means
	// unlimited, which only tests use.
	MaxRequests int
	// CleanupAllowance is how many further requests may be sent, once the
	// budget is spent, by work marked with Cleanup.
	CleanupAllowance int
	// Audit receives one record for every Do call, after its outcome is known,
	// including requests that were refused and never sent. If it ever returns
	// an error, every later request is refused: a request log with silent gaps
	// is worse than a run that stops. Nil disables the log, which only tests do.
	Audit func(AuditRecord) error
	// Guard decides whether a state-changing request may be sent. Nil behaves
	// as the safe profile with no grants: every state-changing request is
	// refused, so a client built without one fails closed.
	Guard *Guard
}

// Client performs scope-enforced HTTP requests and captures redacted evidence.
type Client struct {
	opts     Options
	policy   *scope.Policy
	red      *redact.Redactor
	resolver Resolver
	dial     DialFunc
	hc       *http.Client
	now      func() time.Time
	limiter  *limiter
	budget   *budget

	auditSeq    atomic.Int64
	auditBroken atomic.Bool
	closed      atomic.Bool

	healthMu sync.Mutex
	health   map[string]*health
}

// AuditRecord is what the request log learns about one Do call. Every string in
// it is already redacted.
type AuditRecord struct {
	Seq      int64
	Time     time.Time
	Method   string
	URL      string
	Identity string
	// Source is the request's Source: empty for Sulayi's own requests.
	Source  string
	Cleanup bool
	// Outcome is "sent", "refused" (by the safety guard, scope or the budget),
	// "not_sent" (cancelled before it left) or "error" (it may have reached the
	// target and no response came back).
	Outcome string
	Reason  string
	Status  int
	Elapsed time.Duration
}

// Defaults applied when Options leaves a field zero.
const (
	DefaultTimeout                = 20 * time.Second
	DefaultMaxBodyBytes           = 1 << 20 // 1 MiB
	DefaultMaxResponseHeaderBytes = 1 << 18 // 256 KiB
	DefaultUserAgent              = "Sulayi (+https://github.com/jaylordibe/sulayi)"
)

// New builds a Client. It returns an error rather than falling back to an
// unrestricted client if no policy is supplied, because a client without a
// policy is exactly the failure this package exists to prevent.
func New(opts Options) (*Client, error) {
	if opts.Policy == nil {
		return nil, errors.New("httpx: a scope policy is required")
	}
	if opts.Redactor == nil {
		return nil, errors.New("httpx: a redactor is required")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if opts.MaxResponseHeaderBytes <= 0 {
		opts.MaxResponseHeaderBytes = DefaultMaxResponseHeaderBytes
	}
	if opts.UserAgent == "" {
		opts.UserAgent = DefaultUserAgent
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}

	c := &Client{
		opts:    opts,
		policy:  opts.Policy,
		red:     opts.Redactor,
		now:     opts.Now,
		limiter: newLimiter(opts.RequestsPerSecond),
		budget:  newBudget(opts.MaxRequests, opts.CleanupAllowance),
	}
	c.resolver = opts.Resolver
	if c.resolver == nil {
		c.resolver = defaultResolver
	}
	c.dial = opts.Dial
	if c.dial == nil {
		c.dial = defaultDial
	}

	transport := &http.Transport{
		// Never inherit proxy settings from the environment: a proxy would be
		// handed the connection and our IP checks would never run.
		Proxy: nil,
		// One dial per request keeps the URL gate and the address gate 1:1.
		DisableKeepAlives:      true,
		DialContext:            c.dialContext,
		MaxResponseHeaderBytes: opts.MaxResponseHeaderBytes,
		TLSHandshakeTimeout:    10 * time.Second,
		ResponseHeaderTimeout:  opts.Timeout,
		ExpectContinueTimeout:  1 * time.Second,
		ForceAttemptHTTP2:      false,
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
	}

	c.hc = &http.Client{
		Transport: transport,
		Timeout:   opts.Timeout,
		// Redirects are never followed automatically. A redirect is evidence,
		// and its target must pass scope evaluation as a fresh request.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c, nil
}

// defaultResolver resolves a host to netip addresses using the standard
// resolver.
func defaultResolver(ctx context.Context, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	return ips, nil
}

// defaultDial opens a TCP connection with Happy Eyeballs disabled, so the
// address dialled is the address that was evaluated.
func defaultDial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		// Negative disables the dual-stack fallback race.
		FallbackDelay: -1,
	}
	return d.DialContext(ctx, network, addr)
}

// dialContext resolves, evaluates and connects.
//
// The address handed to us is the URL's host and port. We resolve it ourselves,
// require every resolved address to be permitted, and then connect to a literal
// IP so that no second resolution can occur. Requiring *all* addresses to pass —
// rather than picking the first that does — is deliberate: a rebinding target
// returns both a permitted and a forbidden address, and choosing the permitted
// one would let the attack proceed on a retry.
func (c *Client) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := scope.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("httpx: cannot parse dial address: %w", err)
	}

	var addrs []netip.Addr
	if literal, perr := netip.ParseAddr(host); perr == nil {
		addrs = []netip.Addr{literal}
	} else {
		resolved, rerr := c.resolver(ctx, host)
		if rerr != nil {
			return nil, fmt.Errorf("httpx: cannot resolve host: %w", rerr)
		}
		if len(resolved) == 0 {
			return nil, fmt.Errorf("httpx: host resolved to no addresses")
		}
		addrs = resolved
	}

	for _, a := range addrs {
		if d := c.policy.CheckDial(host, a); !d.Allowed {
			return nil, &ErrOutOfScope{Target: a.String(), Reason: d.Reason}
		}
	}

	// Each authorized address is tried in turn until one connects.
	//
	// Every address was checked above, and a single out-of-scope address among
	// them already refused the whole request — so falling through to the second
	// candidate cannot reach anywhere the first could not. What it fixes is a
	// name that resolves to more addresses than the target listens on, which is
	// the ordinary case for "localhost" on a machine with IPv6: it resolves to
	// ::1 and 127.0.0.1, and a great many development servers bind only IPv4.
	// Dialling addrs[0] and giving up turned "sulayi attack http://localhost:3000"
	// — the most natural first command anyone types — into a connection-refused
	// abort against a target that was running and reachable.
	//
	// This is sequential, not Happy Eyeballs: the addresses are not raced, so
	// one request still makes one connection and the URL gate and the address
	// gate stay one-to-one.
	var lastErr error
	for _, a := range addrs {
		chosen := a.WithZone("")
		if chosen.Is4In6() {
			chosen = chosen.Unmap()
		}
		dialAddr := net.JoinHostPort(chosen.String(), fmt.Sprintf("%d", port))

		conn, err := c.dial(ctx, network, dialAddr)
		if err != nil {
			lastErr = err
			// A cancelled or expired context is not something a further
			// candidate can rescue, and retrying would outlive the caller.
			if ctx.Err() != nil {
				break
			}
			continue
		}

		// Verify that the connection actually landed on the evaluated address.
		// An address we cannot verify is refused rather than accepted, so the
		// check fails closed. A verification failure ends the attempt outright
		// rather than moving on: it means something between the resolver and
		// the socket disagreed, and that is not a condition to retry through.
		ra, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			_ = conn.Close()
			return nil, &ErrOutOfScope{
				Target: dialAddr,
				Reason: "the connection's remote address could not be verified",
			}
		}
		got, _ := netip.AddrFromSlice(ra.IP)
		got = got.Unmap().WithZone("")
		if !got.IsValid() || got != chosen {
			_ = conn.Close()
			return nil, &ErrOutOfScope{
				Target: got.String(),
				Reason: "connection landed on an address that was not evaluated",
			}
		}
		return conn, nil
	}
	return nil, lastErr
}

// limiter paces outbound requests.
type limiter struct {
	ticker *time.Ticker
	done   chan struct{}
}

// newLimiter returns a limiter, or nil when pacing is disabled.
func newLimiter(rps float64) *limiter {
	if rps <= 0 {
		return nil
	}
	interval := time.Duration(float64(time.Second) / rps)
	if interval <= 0 {
		interval = time.Millisecond
	}
	return &limiter{ticker: time.NewTicker(interval), done: make(chan struct{})}
}

func (l *limiter) wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-l.done:
		return errClosed
	case <-l.ticker.C:
		return nil
	}
}

// Close stops pacing and releases anything waiting on it. Stopping a ticker does
// not close its channel, so a waiter would otherwise block forever.
func (c *Client) Close() {
	c.closed.Store(true)
	if c.limiter == nil {
		return
	}
	c.limiter.ticker.Stop()
	select {
	case <-c.limiter.done:
	default:
		close(c.limiter.done)
	}
}

// Request describes an exchange to perform.
type Request struct {
	Method string
	URL    string
	Header map[string][]string
	Body   []byte
	// Identity names who the request is sent as, for the request log only. It
	// grants nothing. Empty means anonymous.
	Identity string
	// Source names what asked for the request when it was not Sulayi's own
	// work, such as "engine:nuclei", for the request log only. It grants
	// nothing.
	Source string
	// BoundOrigin, when set, is the only origin this request may go to. An
	// identity sets it to its target's origin, so its credential is never sent
	// to another host, even one that is in scope.
	BoundOrigin string
	// OnSetCookie, when set, receives the response's raw Set-Cookie values.
	// It is honoured only on a request with a BoundOrigin, so the cookies an
	// identity takes in come from the origin its session belongs to. It is
	// called before the response is captured; the values are secrets, and the
	// receiver registers what it keeps with the redactor.
	OnSetCookie func(values []string)

	// authentication marks a request made through Authenticate. It is
	// unexported so that no code outside this package can claim it: the
	// safety guard's authentication exception is reachable only through that
	// one method.
	authentication bool
	// relay marks a request made through Relay: read-only in every profile,
	// with the larger body limit a browser needs, and no evidence captured.
	relay bool
}

// rawResponse is a response as received, kept in memory for the one caller
// that asked for it and never stored.
type rawResponse struct {
	Status    int
	Header    http.Header
	Body      []byte
	Truncated bool
}

// AuthResponse is what an authentication request returned, unredacted and in
// memory only. It exists so that a login flow can read the token or session it
// was issued — which redaction at capture would otherwise mask — and it is
// never stored: Authenticate returns no exchange, so nothing it saw can reach
// evidence. The caller must register what it extracts with the redactor before
// any later request is captured.
type AuthResponse struct {
	Status int
	Body   []byte
	// SetCookies are the raw Set-Cookie header values.
	SetCookies []string
	// Truncated reports that the body exceeded the client's limit.
	Truncated bool
}

// Authenticate sends an identity's configured login or preflight request.
//
// It passes every gate Do does — scope, origin binding, the safety guard, the
// budget, pacing, redirect refusal and the request log — and differs in two
// ways only: the guard's authentication exception may apply, if the exact
// request was registered with AllowAuthentication; and the response comes back
// raw, in memory, instead of as a redacted exchange.
func (c *Client) Authenticate(ctx context.Context, r Request) (AuthResponse, error) {
	r.authentication = true
	r.relay = false
	if c.opts.Audit != nil && c.auditBroken.Load() {
		return AuthResponse{}, &ErrNotSent{Err: errors.New("the request log could not be written, so no further " +
			"request is sent")}
	}
	var raw rawResponse
	at := c.now()
	ex, err := c.do(ctx, r, &raw)
	c.audit(ctx, r, at, ex, err)
	if err != nil {
		return AuthResponse{}, c.redactError(err)
	}
	return AuthResponse{Status: raw.Status, Body: raw.Body, SetCookies: raw.Header.Values("Set-Cookie"),
		Truncated: raw.Truncated}, nil
}

// MaxRelayBodyBytes bounds one response relayed to the browser, or one
// specification read whole. A browser loads whole script bundles, which the
// evidence limit would cut, and a cut bundle is a broken page — as a cut
// specification is a malformed one; past this a response is refused, not
// truncated. It equals openapi.MaxDocumentBytes.
const MaxRelayBodyBytes = 16 << 20

// ErrRelayTooLarge reports a response that was sent and answered, and was over
// MaxRelayBodyBytes, so it was not delivered to the page. Unlike a refusal, it
// reached the target.
type ErrRelayTooLarge struct{ Limit int64 }

func (e *ErrRelayTooLarge) Error() string {
	return fmt.Sprintf("the response exceeded the %d-byte limit for the browser", e.Limit)
}

// RelayResponse is a response relayed to the browser: unredacted, in memory,
// and never stored as evidence.
type RelayResponse struct {
	Status int
	Header http.Header
	Body   []byte
}

// Relay sends a request a browser page made, on the page's behalf. It also
// reads a specification by URL, which is likewise read whole and never evidence.
//
// It passes every gate Do does — origin binding, the safety guard, scope, the
// budget, pacing, redirect refusal and the request log — and adds one: it
// refuses every state-changing request in every profile, aggressive included.
// The browser is discovery, and discovery never changes the target; what the
// page tried to send is still known to the caller, which records it as an
// observed operation. The response is returned raw so the page can render it,
// and none of it becomes evidence.
func (c *Client) Relay(ctx context.Context, r Request) (RelayResponse, error) {
	r.authentication = false
	r.relay = true
	r.Body = nil
	if c.opts.Audit != nil && c.auditBroken.Load() {
		return RelayResponse{}, &ErrNotSent{Err: errors.New("the request log could not be written, so no " +
			"further request is sent")}
	}
	var raw rawResponse
	at := c.now()
	ex, err := c.do(ctx, r, &raw)
	if err == nil && raw.Truncated {
		err = &ErrRelayTooLarge{Limit: MaxRelayBodyBytes}
		ex.Err = err.Error()
		ex.Response = nil
		// It was sent: the log says so, with the reason it was not delivered.
		c.audit(ctx, r, at, model.Exchange{Request: ex.Request, Response: &model.CapturedResponse{
			Status: raw.Status}, Err: ex.Err}, nil)
		return RelayResponse{}, c.redactError(err)
	}
	c.audit(ctx, r, at, ex, err)
	if err != nil {
		return RelayResponse{}, c.redactError(err)
	}
	return RelayResponse{Status: raw.Status, Header: raw.Header, Body: raw.Body}, nil
}

// Do performs a request and returns a redacted exchange.
//
// A transport failure is returned inside the exchange, not only as an error, so
// that a caller can record what was attempted. The error is also returned so a
// caller cannot mistake a failure for a response.
//
// Every call is recorded in the request log exactly once, whatever happened.
func (c *Client) Do(ctx context.Context, r Request) (model.Exchange, error) {
	if c.opts.Audit != nil && c.auditBroken.Load() {
		err := &ErrNotSent{Err: errors.New("the request log could not be written, so no further " +
			"request is sent")}
		return model.Exchange{
			Request: model.CapturedRequest{Method: strings.ToUpper(r.Method), URL: c.red.URL(r.URL)},
			Err:     err.Error(),
		}, err
	}
	at := c.now()
	ex, err := c.do(ctx, r, nil)
	c.audit(ctx, r, at, ex, err)
	if err != nil {
		err = c.redactError(err)
	}
	return ex, err
}

// redactedError carries an error out of Do with its text redacted and its
// meaning intact.
//
// Callers put an error's text into ledger details and from there into the
// report, so the raw text must not leave the client: Go's url.Error renders the
// full request URL, query string included. The chain is kept, so a caller can
// still ask whether a request was refused, out of budget or cancelled — but for
// a url.Error the chain continues from its cause, so the raw URL is not
// reachable through Unwrap either.
type redactedError struct {
	msg string
	err error
}

func (e *redactedError) Error() string { return e.msg }
func (e *redactedError) Unwrap() error { return e.err }

func (c *Client) redactError(err error) error {
	cause := err
	var ue *url.Error
	if errors.As(err, &ue) {
		cause = ue.Err
	}
	return &redactedError{msg: c.red.Error(err), err: cause}
}

// audit records one call. Classifying the outcome by error type rather than
// by message keeps "refused, nothing sent" distinct from "sent, and the
// response was lost", which is the difference an operator reconstructing a run
// needs most.
func (c *Client) audit(ctx context.Context, r Request, at time.Time, ex model.Exchange, err error) {
	if c.opts.Audit == nil {
		return
	}
	rec := AuditRecord{
		Seq:      c.auditSeq.Add(1),
		Time:     at,
		Method:   ex.Request.Method,
		URL:      ex.Request.URL,
		Identity: r.Identity,
		Source:   r.Source,
		Cleanup:  isCleanup(ctx),
		Reason:   ex.Err,
	}
	if rec.Identity == "" {
		rec.Identity = model.AnonymousIdentity().ID
	}
	var (
		refused *ErrRefused
		scope   *ErrOutOfScope
		spent   *ErrBudgetExceeded
		notSent *ErrNotSent
	)
	switch {
	case err == nil && ex.Response != nil:
		rec.Outcome = "sent"
		rec.Status = ex.Response.Status
		rec.Elapsed = ex.Response.Elapsed
	case errors.As(err, &refused), errors.As(err, &scope), errors.As(err, &spent):
		rec.Outcome = "refused"
	case errors.As(err, &notSent):
		rec.Outcome = "not_sent"
	default:
		rec.Outcome = "error"
	}
	if aerr := c.opts.Audit(rec); aerr != nil {
		c.auditBroken.Store(true)
	}
}

// errClosed reports a request made after the client was closed. It used to be
// sent anyway, unpaced, because a closed limiter released its waiters.
var errClosed = errors.New("httpx: the client is closed")

// do performs one request without recording it.
// When raw is non-nil the unredacted response is written to it as well.
func (c *Client) do(ctx context.Context, r Request, raw *rawResponse) (model.Exchange, error) {
	if c.closed.Load() {
		err := &ErrNotSent{Err: errClosed}
		return model.Exchange{
			Request: model.CapturedRequest{Method: strings.ToUpper(r.Method), URL: c.red.URL(r.URL)},
			Err:     err.Error(),
		}, err
	}
	captured := model.CapturedRequest{
		Method: strings.ToUpper(r.Method),
		URL:    c.red.URL(r.URL),
		Header: c.red.Header(r.Header),
	}
	if len(r.Body) > 0 {
		captured.Body = c.red.Bytes(r.Body)
	}

	// A credential goes only to the origin it belongs to. Scope may name
	// several hosts; that is authorization to contact them, not to hand each of
	// them every identity's credential.
	if r.BoundOrigin != "" {
		want, werr := scope.ParseOrigin(r.BoundOrigin)
		got, gerr := scope.ParseOrigin(r.URL)
		if werr != nil || gerr != nil || got != want {
			err := &ErrRefused{Method: captured.Method, Target: c.red.URL(r.URL),
				Reason: "this identity's credential is bound to its target's origin, and the request " +
					"is to a different origin"}
			return model.Exchange{Request: captured, Err: c.red.Error(err)}, err
		}
	}

	// A browser page only ever reads through Sulayi, whatever the profile.
	if r.relay && c.opts.Guard.StateChanging(captured.Method, r.URL) {
		err := &ErrRefused{Method: captured.Method, Target: c.red.URL(r.URL),
			Reason: "the browser only reads: a state-changing request a page makes is recorded, never sent"}
		return model.Exchange{Request: captured, Err: c.red.Error(err)}, err
	}

	// The safety guard runs first: a refused request sends nothing, waits for
	// nothing and consumes nothing.
	err := c.opts.Guard.check(captured.Method, r.URL, r.Body, r.authentication)
	if err == nil {
		err = c.opts.Guard.checkPayload(captured.Method, r.URL, r.Header, r.Body)
	}
	if err != nil {
		var refused *ErrRefused
		if errors.As(err, &refused) {
			refused.Target = c.red.URL(refused.Target)
		}
		return model.Exchange{Request: captured, Err: c.red.Error(err)}, err
	}

	// Gate one: the URL, before any resolution, and before anything is spent
	// on a request that could never be sent.
	if d := c.policy.CheckURL(r.URL); !d.Allowed {
		err := &ErrOutOfScope{Target: c.red.URL(r.URL), Reason: d.Reason}
		return model.Exchange{Request: captured, Err: c.red.Error(err)}, err
	}

	// A target that is failing is left alone. Restoring a fixture is still
	// attempted: leaving data modified is worse than one more request.
	h := c.healthOf(r.URL)
	if reason := h.haltedReason(); reason != "" && !isCleanup(ctx) {
		err := &ErrNotSent{Err: errors.New("the target " + reason)}
		return model.Exchange{Request: captured, Err: c.red.Error(err)}, err
	}

	// The budget is taken before pacing, so a spent budget refuses at once
	// rather than after waiting for a slot it would not use.
	if err := c.budget.take(isCleanup(ctx)); err != nil {
		return model.Exchange{Request: captured, Err: c.red.Error(err)}, err
	}

	// Wait out a pause the target asked for (429 or 503), then pace, so the
	// limit covers every request the assessment makes rather than every check.
	if err := h.wait(ctx); err != nil {
		err = &ErrNotSent{Err: err}
		return model.Exchange{Request: captured, Err: c.red.Error(err)}, err
	}
	if err := c.limiter.wait(ctx); err != nil {
		err = &ErrNotSent{Err: err}
		return model.Exchange{Request: captured, Err: c.red.Error(err)}, err
	}

	req, err := http.NewRequestWithContext(ctx, captured.Method, r.URL, bodyReader(r.Body))
	if err != nil {
		return model.Exchange{Request: captured, Err: c.red.Error(err)}, err
	}
	for k, vs := range r.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.opts.UserAgent)
	}

	start := c.now()
	resp, err := c.hc.Do(req)
	if err != nil {
		// A cancelled run is not the target failing.
		if ctx.Err() == nil {
			h.observe(nil)
		}
		return model.Exchange{Request: captured, Err: c.red.Error(err)}, err
	}
	defer func() { _ = resp.Body.Close() }()
	h.observe(resp)

	limit := c.opts.MaxBodyBytes
	if r.relay {
		limit = MaxRelayBodyBytes
	}
	body, truncated, readErr := readBounded(resp.Body, limit)
	if readErr != nil && !errors.Is(readErr, ErrBodyTooLarge) {
		ex := model.Exchange{Request: captured, Err: c.red.Error(readErr)}
		return ex, readErr
	}

	if raw != nil {
		raw.Status = resp.StatusCode
		raw.Header = resp.Header.Clone()
		raw.Body = append([]byte(nil), body...)
		raw.Truncated = truncated
	}
	if r.OnSetCookie != nil && r.BoundOrigin != "" {
		if sc := resp.Header.Values("Set-Cookie"); len(sc) > 0 {
			r.OnSetCookie(append([]string(nil), sc...))
		}
	}
	if r.relay {
		// Nothing a page loads becomes evidence, so none of it is redacted
		// and kept; the log records the status alone.
		return model.Exchange{Request: captured, Response: &model.CapturedResponse{
			Status: resp.StatusCode, Elapsed: c.now().Sub(start)}}, nil
	}

	captureResp := &model.CapturedResponse{
		Status:        resp.StatusCode,
		Proto:         resp.Proto,
		Header:        c.red.Header(resp.Header),
		Body:          c.red.Bytes(body),
		BodyTruncated: truncated,
		Elapsed:       c.now().Sub(start),
	}
	return model.Exchange{Request: captured, Response: captureResp}, nil
}

// bodyReader avoids sending a non-nil reader for an empty body, which would set
// Content-Length: 0 on requests that should have no body at all.
func bodyReader(b []byte) io.Reader {
	if len(b) == 0 {
		return nil
	}
	return strings.NewReader(string(b))
}

// truncationTail is discarded from a truncated body.
//
// Redaction runs after capture, so a secret straddling the cut would survive as
// a prefix that no longer matches any pattern — a JWT sliced mid-signature is
// still fully readable base64. Dropping a tail from an already-truncated body
// costs nothing (the body is incomplete regardless) and closes that boundary.
const truncationTail = 4096

// readBounded reads at most limit bytes and reports whether more remained.
//
// It reads limit+1 bytes so that "exactly at the limit" is distinguishable from
// "truncated", and it never trusts Content-Length.
func readBounded(r io.Reader, limit int64) ([]byte, bool, error) {
	buf, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return buf, false, err
	}
	if int64(len(buf)) <= limit {
		return buf, false, nil
	}
	cut := limit
	if cut > truncationTail {
		cut -= truncationTail
	}
	return buf[:cut], true, nil
}

// RedirectLocation returns the redirect target of a response resolved against
// the request URL, or "" if the response is not a redirect.
//
// Callers must re-evaluate the returned URL against scope before following it;
// nothing here follows anything.
func RedirectLocation(requestURL string, resp *model.CapturedResponse) string {
	if resp == nil || resp.Status < 300 || resp.Status > 399 {
		return ""
	}
	loc := resp.HeaderValue("Location")
	if loc == "" {
		return ""
	}
	base, err := url.Parse(requestURL)
	if err != nil {
		return ""
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return ""
	}
	return base.ResolveReference(ref).String()
}
