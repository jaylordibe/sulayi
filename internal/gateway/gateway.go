// Package gateway runs the container target-facing engines share a network
// namespace with, and serves what they send through Sulayi's own HTTP client
// (ADR-0030).
//
// The container, built from cmd/sulayi-gateway, has no network of its own and
// relays each connection an engine opens over its standard streams. This
// package reads them, serves them as an HTTP proxy, terminates TLS with a
// certificate authority that exists for the run only, and sends each request
// with Send, so scope, the safety guard, the budget, pacing and the request log
// apply to an engine exactly as to a native check.
package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/gateway/wire"
	"github.com/jaylordibe/sulayi/internal/proc"
)

// Runtime is what the gateway needs of a container runtime. *container.Runtime
// satisfies it.
type Runtime interface {
	Command(ctx context.Context, s container.RunSpec) (*exec.Cmd, error)
	Run(ctx context.Context, s container.RunSpec) (proc.Result, error)
	Remove(name string) error
	ImagePresent(ctx context.Context, ref string) (bool, error)
}

// Config describes one gateway.
type Config struct {
	// Image is the gateway image.
	Image string
	// Name is the container's name; the probe runs as Name + "-probe".
	Name string
	// Send sends what engines ask for, as one identity.
	Send Send
	// Strip names headers, beyond the standard credential headers, that carry
	// the bound identity's credential and are removed from what engines send.
	Strip []string
	// Lifetime bounds the run's certificate authority. Zero means a day.
	Lifetime time.Duration
	// Now supplies the clock.
	Now func() time.Time
}

const (
	readyTimeout = 30 * time.Second
	probeTimeout = 60 * time.Second
	stopTimeout  = 10 * time.Second

	gatewayUser = "65534:65534"
)

// Gateway is a running gateway.
type Gateway struct {
	name   string
	rt     Runtime
	ca     *authority
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stderr *bytes.Buffer
	w      *wire.Writer
	mux    *wire.Mux
	ln     *pipeListener
	srv    *http.Server
	cancel context.CancelFunc
	kill   context.CancelFunc
	exited chan struct{}

	closeOnce sync.Once
}

// Name is the container whose network an engine joins.
func (g *Gateway) Name() string { return g.name }

// CACert is the PEM certificate of the run's authority, for an engine to trust.
func (g *Gateway) CACert() []byte { return append([]byte(nil), g.ca.certPEM...) }

// Start runs the gateway, waits until it listens, and demonstrates that its
// network namespace reaches nothing but the gateway. A gateway that cannot be
// shown to be isolated is stopped and an error says why.
func Start(ctx context.Context, rt Runtime, cfg Config) (*Gateway, error) {
	if cfg.Image == "" {
		return nil, errors.New("this build of Sulayi has no gateway image")
	}
	if cfg.Send == nil {
		return nil, errors.New("gateway: no sender")
	}
	present, err := rt.ImagePresent(ctx, cfg.Image)
	if err != nil {
		return nil, err
	}
	if !present {
		return nil, fmt.Errorf("the gateway image %s is not present; `sulayi engines install` of nuclei, zap or "+
			"schemathesis pulls it, and a development build builds it with `make gateway-image`", cfg.Image)
	}
	now, lifetime := cfg.Now, cfg.Lifetime
	if now == nil {
		now = time.Now
	}
	if lifetime <= 0 {
		lifetime = 24 * time.Hour
	}
	ca, err := newAuthority(now(), lifetime)
	if err != nil {
		return nil, fmt.Errorf("gateway: the run's certificate authority could not be made: %w", err)
	}

	spec := container.RunSpec{
		Name: cfg.Name, Image: cfg.Image, Args: []string{"serve"},
		Interactive: true, ReadOnlyRoot: true, User: gatewayUser,
		Memory: "256m", CPUs: "1", PIDs: 64,
	}
	// The process outlives Start, so its context is not ctx: Close stops it,
	// gracefully first.
	procCtx, kill := context.WithCancel(context.Background())
	cmd, err := rt.Command(procCtx, spec)
	if err != nil {
		kill()
		return nil, err
	}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		kill()
		return nil, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		kill()
		return nil, err
	}
	g := &Gateway{
		name: cfg.Name, rt: rt, ca: ca, cmd: cmd, stdin: stdin, kill: kill,
		stderr: &bytes.Buffer{}, exited: make(chan struct{}),
	}
	cmd.Stderr = &limitedWriter{w: g.stderr, n: 16 << 10}
	if err := cmd.Start(); err != nil {
		kill()
		return nil, fmt.Errorf("gateway: the container could not be started: %w", err)
	}

	sctx, cancel := context.WithCancel(context.Background())
	g.cancel = cancel
	g.w = wire.NewWriter(stdin)
	g.mux = wire.NewMux(g.w)
	g.ln = newPipeListener()
	ready := make(chan struct{})
	go g.read(stdout, ready)
	go func() {
		_ = cmd.Wait()
		close(g.exited)
	}()

	select {
	case <-ready:
	case <-g.exited:
		g.Close()
		return nil, fmt.Errorf("gateway: the container stopped before it listened%s", g.stderrSuffix())
	case <-time.After(readyTimeout):
		g.Close()
		return nil, fmt.Errorf("gateway: the container did not listen within %s%s", readyTimeout, g.stderrSuffix())
	case <-ctx.Done():
		g.Close()
		return nil, ctx.Err()
	}

	if err := g.demonstrateIsolation(ctx, cfg); err != nil {
		g.Close()
		return nil, err
	}

	p := newProxy(sctx, cfg.Send, ca, cfg.Strip)
	g.srv = p.server(p)
	go func() { _ = g.srv.Serve(g.ln) }()
	return g, nil
}

// read demultiplexes the gateway's output until it ends.
func (g *Gateway) read(stdout io.Reader, ready chan struct{}) {
	signaled := false
	defer func() {
		g.mux.CloseAll()
		g.ln.Close()
	}()
	for {
		f, err := wire.Read(stdout)
		if err != nil {
			return
		}
		if f.Stream != wire.Control {
			// A frame for a stream that is not open belongs to one already
			// closed here, and is dropped.
			g.mux.Deliver(f)
			continue
		}
		if !signaled && string(f.Payload) == wire.Ready {
			signaled = true
			close(ready)
			continue
		}
		id, ok := wire.Opens(f.Payload)
		if !ok {
			continue
		}
		if g.mux.Open() >= wire.MaxStreams {
			_ = g.w.Close(id)
			continue
		}
		local, remote := net.Pipe()
		if !g.ln.push(remote) {
			_ = local.Close()
			_ = remote.Close()
			_ = g.w.Close(id)
			continue
		}
		g.mux.Attach(id, local)
	}
}

// demonstrateIsolation runs the probe in the gateway's namespace. It must find
// no interface but loopback, reach no address on the machine, resolve no name,
// and reach the gateway.
func (g *Gateway) demonstrateIsolation(ctx context.Context, cfg Config) error {
	res, err := g.rt.Run(ctx, container.RunSpec{
		Name: cfg.Name + "-probe", Image: cfg.Image, Args: []string{"probe"},
		JoinNetworkOf: cfg.Name, ReadOnlyRoot: true, User: gatewayUser,
		Memory: "128m", CPUs: "1", PIDs: 32,
		Timeout: probeTimeout, MaxStdout: 64 << 10, MaxStderr: 16 << 10,
	})
	if err != nil {
		return fmt.Errorf("the gateway's isolation could not be checked: %v", err)
	}
	return Verdict(res.Stdout)
}

// Verdict reads a probe's output and says why the namespace is not isolated,
// or nil when it is.
func Verdict(out []byte) error {
	var r wire.Report
	if err := json.Unmarshal(bytes.TrimSpace(out), &r); err != nil {
		return fmt.Errorf("the gateway's isolation could not be checked: the probe's report is unreadable")
	}
	var problems []string
	if len(r.Interfaces) > 0 {
		problems = append(problems, "it has network interfaces besides loopback ("+strings.Join(r.Interfaces, ", ")+")")
	}
	if len(r.Reached) > 0 {
		problems = append(problems, "it connected directly to "+strings.Join(r.Reached, ", "))
	}
	if r.Resolved {
		problems = append(problems, "it resolved a name through the runtime's DNS")
	}
	if !r.ProxyReachable {
		problems = append(problems, "it could not reach the gateway it shares a namespace with")
	}
	if len(problems) > 0 {
		return fmt.Errorf("the gateway's network namespace is not isolated on this machine: %s",
			strings.Join(problems, "; "))
	}
	return nil
}

// Close stops the gateway and removes its container. Engines must have
// finished; their connections are cut.
func (g *Gateway) Close() {
	g.closeOnce.Do(func() {
		if g.cancel != nil {
			g.cancel()
		}
		// Closing its input is how the gateway is told to stop.
		_ = g.stdin.Close()
		select {
		case <-g.exited:
		case <-time.After(stopTimeout):
			g.kill()
			<-g.exited
		}
		g.kill()
		_ = g.rt.Remove(g.name)
		if g.srv != nil {
			_ = g.srv.Close()
		}
		g.mux.CloseAll()
		g.ln.Close()
	})
}

func (g *Gateway) stderrSuffix() string {
	s := proc.Sanitize(g.stderr.String(), 300)
	if s == "" {
		return ""
	}
	return ": " + s
}

// pipeListener hands the proxy the connections the gateway relays.
type pipeListener struct {
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn, wire.MaxStreams), done: make(chan struct{})}
}

func (l *pipeListener) push(c net.Conn) bool {
	select {
	case <-l.done:
		return false
	default:
	}
	select {
	case l.conns <- c:
		return true
	default:
		return false
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "sulayi-gateway" }

// limitedWriter keeps the first n bytes and discards the rest.
type limitedWriter struct {
	w  *bytes.Buffer
	n  int
	mu sync.Mutex
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if room := l.n - l.w.Len(); room > 0 {
		if len(p) > room {
			l.w.Write(p[:room])
		} else {
			l.w.Write(p)
		}
	}
	return len(p), nil
}

// discardLog silences the HTTP server's own log: an engine's malformed
// request is the engine's problem, and the log would print what it sent.
var discardLog = log.New(io.Discard, "", 0)
