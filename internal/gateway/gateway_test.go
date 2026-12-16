package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/gateway/wire"
	"github.com/jaylordibe/sulayi/internal/httpx"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/proc"
)

// The gateway's own half runs as this test binary in a child process: the
// same wire.Serve the container runs, listening on a loopback port the test
// connects to as an engine would.
const helperEnv = "SULAYI_GATEWAY_TEST_HELPER"

func TestMain(m *testing.M) {
	if addrFile := os.Getenv(helperEnv); addrFile != "" {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			os.Exit(3)
		}
		if err := os.WriteFile(addrFile, []byte(ln.Addr().String()), 0o600); err != nil {
			os.Exit(3)
		}
		if err := wire.Serve(ln, os.Stdin, os.Stdout); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const testImage = "sha256:" + "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12"

const isolated = `{"interfaces":[],"reached":[],"resolved":false,"proxyReachable":true}`

type fakeRuntime struct {
	t        *testing.T
	addrFile string
	probe    string
	present  bool

	mu      sync.Mutex
	started []container.RunSpec
	ran     []container.RunSpec
	removed []string
}

func newFakeRuntime(t *testing.T) *fakeRuntime {
	return &fakeRuntime{t: t, addrFile: filepath.Join(t.TempDir(), "addr"), probe: isolated, present: true}
}

func (f *fakeRuntime) Command(ctx context.Context, s container.RunSpec) (*exec.Cmd, error) {
	if _, err := s.Argv(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.started = append(f.started, s)
	f.mu.Unlock()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), helperEnv+"="+f.addrFile)
	return cmd, nil
}

func (f *fakeRuntime) Run(_ context.Context, s container.RunSpec) (proc.Result, error) {
	if _, err := s.Argv(); err != nil {
		return proc.Result{}, err
	}
	f.mu.Lock()
	f.ran = append(f.ran, s)
	f.mu.Unlock()
	return proc.Result{Stdout: []byte(f.probe + "\n")}, nil
}

func (f *fakeRuntime) Remove(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.removed = append(f.removed, name)
	return nil
}

func (f *fakeRuntime) ImagePresent(context.Context, string) (bool, error) { return f.present, nil }

// addr is where the helper listens: inside a container, 127.0.0.1:8080.
func (f *fakeRuntime) addr(t *testing.T) string {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(f.addrFile); err == nil && len(b) > 0 {
			return string(b)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the gateway helper never listened")
	return ""
}

// sent is what reached Send: what Sulayi's client was asked to send.
type sent struct {
	Method string
	URL    string
	Header http.Header
	Body   string
}

type recorder struct {
	mu   sync.Mutex
	got  []sent
	err  error
	resp *model.CapturedResponse
}

func (r *recorder) send(_ context.Context, method, u string, header map[string][]string, body []byte) (model.Exchange, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, sent{Method: method, URL: u, Header: http.Header(header), Body: string(body)})
	if r.err != nil {
		return model.Exchange{Err: r.err.Error()}, r.err
	}
	resp := r.resp
	if resp == nil {
		resp = &model.CapturedResponse{Status: 200, Header: map[string][]string{
			"Content-Type": {"text/plain"}, "Set-Cookie": {"session=[REDACTED]"},
			"Content-Length": {"999"}, "Connection": {"keep-alive"},
		}, Body: []byte("from " + u)}
	}
	return model.Exchange{Response: resp}, nil
}

func (r *recorder) all() []sent {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]sent(nil), r.got...)
}

func start(t *testing.T, rt *fakeRuntime, rec *recorder, strip ...string) *Gateway {
	t.Helper()
	g, err := Start(context.Background(), rt, Config{Image: testImage, Name: "sulayi-run1-gateway",
		Send: rec.send, Strip: strip})
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(g.Close)
	return g
}

// engine is an HTTP client configured as an engine in the gateway's namespace
// is: the gateway as its proxy, and the run's authority as its only root.
func engine(t *testing.T, g *Gateway, addr string) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(g.CACert()) {
		t.Fatal("the run's certificate is not PEM")
	}
	proxy, _ := url.Parse("http://" + addr)
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: pool},
		DisableCompression: true,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func TestAnEngineRequestIsSentOnlyThroughSulayisClientWithoutItsCredentials(t *testing.T) {
	rt, rec := newFakeRuntime(t), &recorder{}
	g := start(t, rt, rec, "X-Api-Key")
	c := engine(t, g, rt.addr(t))

	req, _ := http.NewRequest("POST", "http://target.test/items?q=1", strings.NewReader(`{"a":1}`))
	req.Header.Set("Authorization", "Bearer engine-supplied")
	req.Header.Set("Cookie", "sid=engine")
	req.Header.Set("X-Api-Key", "engine-key")
	req.Header.Set("Accept-Encoding", "gzip")
	req.Header.Set("Connection", "X-Hop")
	req.Header.Set("X-Hop", "1")
	req.Header.Set("X-Template", "kept")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "from http://target.test/items?q=1" {
		t.Fatalf("got %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("Set-Cookie") != "session=[REDACTED]" {
		t.Errorf("the redacted response header was not passed on: %v", resp.Header)
	}

	got := rec.all()
	if len(got) != 1 {
		t.Fatalf("Send was called %d times", len(got))
	}
	s := got[0]
	if s.Method != "POST" || s.URL != "http://target.test/items?q=1" || s.Body != `{"a":1}` {
		t.Errorf("sent %+v", s)
	}
	for _, h := range []string{"Authorization", "Cookie", "X-Api-Key", "Accept-Encoding", "Connection",
		"X-Hop", "Proxy-Authorization", "Host", "Content-Length"} {
		if v := s.Header.Values(h); len(v) > 0 {
			t.Errorf("%s reached Sulayi's client: %q", h, v)
		}
	}
	if s.Header.Get("X-Template") != "kept" {
		t.Errorf("an ordinary header was dropped: %v", s.Header)
	}
}

func TestHTTPSIsTerminatedWithTheRunsOwnAuthority(t *testing.T) {
	rt, rec := newFakeRuntime(t), &recorder{}
	g := start(t, rt, rec)
	c := engine(t, g, rt.addr(t))

	for _, tc := range []struct{ in, want string }{
		{"https://target.test/a?b=c", "https://target.test/a?b=c"},
		{"https://target.test:8443/x", "https://target.test:8443/x"},
		{"https://127.0.0.1:9443/ip", "https://127.0.0.1:9443/ip"},
	} {
		resp, err := c.Get(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.in, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if string(body) != "from "+tc.want {
			t.Errorf("%s: body %q", tc.in, body)
		}
	}
	got := rec.all()
	if len(got) != 3 || got[0].URL != "https://target.test/a?b=c" || got[1].URL != "https://target.test:8443/x" {
		t.Errorf("sent %+v", got)
	}

	// An engine that does not trust this run's authority cannot be fooled
	// into thinking it reached a publicly trusted host.
	other := engine(t, g, rt.addr(t))
	other.Transport.(*http.Transport).TLSClientConfig = &tls.Config{RootCAs: x509.NewCertPool()}
	if _, err := other.Get("https://target.test/"); err == nil {
		t.Error("a client without the run's authority accepted its certificate")
	}
}

// The tunnel decides where a request goes. Neither a Host header inside it nor
// a request line in absolute or opaque form can name another host or port.
func TestTheTunnelNotTheHostHeaderDecidesTheDestination(t *testing.T) {
	for _, line := range []string{
		"GET /x HTTP/1.1\r\nHost: elsewhere.test",
		"GET https:.evil.test/x HTTP/1.1\r\nHost: target.test",
		"GET https::8443/x HTTP/1.1\r\nHost: target.test",
		"GET https:@evil.test/x HTTP/1.1\r\nHost: target.test",
		"GET https://evil.test/x HTTP/1.1\r\nHost: target.test",
	} {
		rt, rec := newFakeRuntime(t), &recorder{}
		g := start(t, rt, rec)
		raw, err := net.Dial("tcp", rt.addr(t))
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintf(raw, "CONNECT target.test:443 HTTP/1.1\r\nHost: target.test:443\r\n\r\n")
		resp, err := http.ReadResponse(bufio.NewReader(raw), nil)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("CONNECT: %v %v", resp, err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(g.CACert())
		tc := tls.Client(raw, &tls.Config{RootCAs: pool, ServerName: "target.test"})
		fmt.Fprintf(tc, "%s\r\nConnection: close\r\n\r\n", line)
		_, _ = io.ReadAll(tc)
		raw.Close()
		for _, s := range rec.all() {
			if s.URL != "https://target.test/x" {
				t.Errorf("%q was sent to %s, outside the tunnel's host", line, s.URL)
			}
		}
		g.Close()
	}
}

func TestWhatSulayiDoesNotSendIsAnsweredByTheGateway(t *testing.T) {
	for _, tc := range []struct {
		err    error
		status int
		kind   string
	}{
		{&httpx.ErrOutOfScope{Target: "http://other.test/", Reason: "host not in scope"}, 403, "refused"},
		{&httpx.ErrRefused{Method: "DELETE", Target: "http://target.test/", Reason: "safe profile"}, 403, "refused"},
		// Not a 5xx: an engine would report it as the target failing.
		{&httpx.ErrBudgetExceeded{Limit: 10}, 429, "not-sent"},
		{&httpx.ErrNotSent{Err: errors.New("this engine has used its part")}, 429, "not-sent"},
		{errors.New("connection reset"), 502, "error"},
	} {
		rt, rec := newFakeRuntime(t), &recorder{err: tc.err}
		g := start(t, rt, rec)
		resp, err := engine(t, g, rt.addr(t)).Get("http://target.test/")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.status || resp.Header.Get(HeaderGateway) != tc.kind ||
			!strings.Contains(string(body), tc.err.Error()) {
			t.Errorf("%v: got %d %q %q", tc.err, resp.StatusCode, resp.Header.Get(HeaderGateway), body)
		}
		g.Close()
	}
}

func TestAnOversizedBodyIsNotRelayed(t *testing.T) {
	rt, rec := newFakeRuntime(t), &recorder{}
	g := start(t, rt, rec)
	resp, err := engine(t, g, rt.addr(t)).Post("http://target.test/", "application/octet-stream",
		strings.NewReader(strings.Repeat("x", MaxRequestBody+1)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge || len(rec.all()) != 0 {
		t.Errorf("status %d, %d sent", resp.StatusCode, len(rec.all()))
	}
}

func TestATruncatedBodyIsMarked(t *testing.T) {
	rt := newFakeRuntime(t)
	rec := &recorder{resp: &model.CapturedResponse{Status: 200, Body: []byte("part"), BodyTruncated: true}}
	g := start(t, rt, rec)
	resp, err := engine(t, g, rt.addr(t)).Get("http://target.test/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.Header.Get(HeaderTruncated) != "true" || resp.ContentLength != 4 {
		t.Errorf("headers %v, length %d", resp.Header, resp.ContentLength)
	}
}

func TestManyConnectionsAtOnceAreEachAnswered(t *testing.T) {
	rt, rec := newFakeRuntime(t), &recorder{}
	g := start(t, rt, rec)
	c := engine(t, g, rt.addr(t))
	var wg sync.WaitGroup
	errs := make(chan error, 40)
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			u := fmt.Sprintf("http://target.test/%d", i)
			if i%2 == 1 {
				u = fmt.Sprintf("https://target.test/%d", i)
			}
			resp, err := c.Get(u)
			if err != nil {
				errs <- err
				return
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if string(body) != "from "+u {
				errs <- fmt.Errorf("%s answered %q", u, body)
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

func TestTheGatewayHasNoNetworkAndTheProbeSharesOnlyItsNamespace(t *testing.T) {
	rt := newFakeRuntime(t)
	g := start(t, rt, &recorder{})
	if len(rt.started) != 1 || len(rt.ran) != 1 {
		t.Fatalf("started %d, ran %d", len(rt.started), len(rt.ran))
	}
	gw, probe := rt.started[0], rt.ran[0]
	argv, _ := gw.Argv()
	flat := strings.Join(argv, " ")
	for _, want := range []string{"--network none", "--read-only", "--cap-drop=ALL", "--user 65534:65534",
		"--interactive", "--pull=never"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the gateway runs without %q: %s", want, flat)
		}
	}
	if gw.JoinNetworkOf != "" || len(gw.Mounts) != 0 || len(gw.Env) != 0 {
		t.Errorf("the gateway was given a network, a mount or an environment: %+v", gw)
	}
	if probe.JoinNetworkOf != g.Name() || probe.Args[0] != "probe" {
		t.Errorf("the probe did not run in the gateway's namespace: %+v", probe)
	}
	g.Close()
	if len(rt.removed) == 0 || rt.removed[0] != g.Name() {
		t.Errorf("the gateway container was not removed: %v", rt.removed)
	}
}

func TestAGatewayWhoseIsolationIsNotShownIsStopped(t *testing.T) {
	for _, probe := range []string{
		`{"interfaces":["eth0"],"reached":[],"resolved":false,"proxyReachable":true}`,
		`{"interfaces":[],"reached":["host.docker.internal:80"],"resolved":false,"proxyReachable":true}`,
		`{"interfaces":[],"reached":[],"resolved":true,"proxyReachable":true}`,
		`{"interfaces":[],"reached":[],"resolved":false,"proxyReachable":false}`,
		`not json`,
	} {
		rt := newFakeRuntime(t)
		rt.probe = probe
		_, err := Start(context.Background(), rt, Config{Image: testImage, Name: "sulayi-run1-gateway",
			Send: (&recorder{}).send})
		if err == nil {
			t.Errorf("%s: the gateway was started", probe)
			continue
		}
		if len(rt.removed) == 0 {
			t.Errorf("%s: the gateway container was left running", probe)
		}
	}
}

func TestWithoutAGatewayImageThereIsNoGateway(t *testing.T) {
	rt := newFakeRuntime(t)
	if _, err := Start(context.Background(), rt, Config{Name: "sulayi-run1-gateway", Send: (&recorder{}).send}); err == nil {
		t.Error("started without an image")
	}
	rt.present = false
	_, err := Start(context.Background(), rt, Config{Image: testImage, Name: "sulayi-run1-gateway",
		Send: (&recorder{}).send})
	if err == nil || !strings.Contains(err.Error(), "make gateway-image") {
		t.Errorf("a missing image: %v", err)
	}
	if len(rt.started) != 0 {
		t.Error("a container was started")
	}
}
