package gateway

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jaylordibe/sulayi/internal/httpx"
	"github.com/jaylordibe/sulayi/internal/model"
)

// Send sends one request an engine made, as the identity the gateway is bound
// to, and returns what came back. It is httpx.Client.Do, or an identity's
// DoWithBody, which ends in it: every gate of the client applies.
type Send func(ctx context.Context, method, url string, header map[string][]string, body []byte) (model.Exchange, error)

const (
	// MaxRequestBody bounds a request body an engine sends.
	MaxRequestBody = 4 << 20
	// requestTimeout bounds one relayed request, on top of the client's own
	// timeout, which applies to the request it sends.
	requestTimeout = 2 * time.Minute

	// HeaderGateway tells an engine, and anyone reading its output, that a
	// response came from the gateway rather than the target.
	HeaderGateway = "X-Sulayi-Gateway"
	// HeaderTruncated marks a response whose body was cut at the client's
	// evidence limit.
	HeaderTruncated = "X-Sulayi-Truncated"
)

// hopByHop are the headers that describe one connection (RFC 9110, 7.6.1) and
// are never forwarded.
var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Te", "Trailer", "Transfer-Encoding", "Upgrade",
	"Proxy-Authenticate", "Proxy-Authorization",
}

// credentials are the headers that carry a credential. An engine holds none of
// Sulayi's, so whatever it puts in them is removed, and the identity the
// gateway is bound to supplies its own.
var credentials = []string{"Authorization", "Cookie", "Proxy-Authorization"}

// proxy is the HTTP proxy engines talk to, served in this process over the
// connections the gateway relays.
type proxy struct {
	send  Send
	ca    *authority
	strip map[string]bool
	ctx   context.Context

	wg sync.WaitGroup
}

func newProxy(ctx context.Context, send Send, ca *authority, extraStrip []string) *proxy {
	strip := map[string]bool{
		// Sulayi's client sets the length from the body, and asks for and
		// decodes compression itself, so the body it hands back is plain text
		// that redaction can read.
		"Content-Length": true, "Accept-Encoding": true, "Host": true,
	}
	for _, list := range [][]string{hopByHop, credentials, extraStrip} {
		for _, h := range list {
			strip[http.CanonicalHeaderKey(h)] = true
		}
	}
	return &proxy{send: send, ca: ca, strip: strip, ctx: ctx}
}

func (p *proxy) server(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return p.ctx },
		ErrorLog:          discardLog,
	}
}

// ServeHTTP handles a request an engine sent to the proxy: a CONNECT, or a
// request in absolute form.
func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.connect(w, r)
		return
	}
	if !r.URL.IsAbs() || (r.URL.Scheme != "http" && r.URL.Scheme != "https") || r.URL.Host == "" {
		gatewayError(w, http.StatusBadRequest, "refused",
			"the gateway is a proxy: send an absolute http or https URL, or CONNECT")
		return
	}
	u := *r.URL
	u.User = nil
	p.relay(w, r, u.String())
}

// connect accepts a tunnel, terminates TLS with a certificate this run's
// authority issued for the host asked for, and serves the requests inside it.
func (p *proxy) connect(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if n, perr := strconv.Atoi(port); err != nil || perr != nil || n < 1 || n > 65535 || host == "" {
		gatewayError(w, http.StatusBadRequest, "refused", "CONNECT needs host:port")
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		gatewayError(w, http.StatusInternalServerError, "error", "the tunnel could not be opened")
		return
	}
	conn, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		_ = conn.Close()
		return
	}
	var raw net.Conn = conn
	if brw.Reader.Buffered() > 0 {
		raw = &bufferedConn{Conn: conn, r: brw.Reader}
	}
	tlsConn := tls.Server(raw, &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			// The certificate names the host the tunnel was opened to; the
			// request goes there whatever name the engine presents.
			return p.ca.leaf(host)
		},
	})
	authority := host
	if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if port != "443" {
		authority += ":" + port
	}
	inner := p.server(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			gatewayError(w, http.StatusBadRequest, "refused", "CONNECT inside a tunnel is not relayed")
			return
		}
		// The tunnel decides where a request goes: not the Host header an
		// engine writes inside it, and not a request line in absolute or
		// opaque form, whose parts would otherwise be read as part of the
		// path ("GET https:.other.example/").
		if r.URL.IsAbs() || r.URL.Opaque != "" || r.URL.Host != "" || !strings.HasPrefix(r.URL.Path, "/") {
			gatewayError(w, http.StatusBadRequest, "refused",
				"inside a tunnel, send a request in origin form (a path starting with /)")
			return
		}
		u := url.URL{Scheme: "https", Host: authority, Path: r.URL.Path, RawPath: r.URL.RawPath,
			RawQuery: r.URL.RawQuery}
		p.relay(w, r, u.String())
	}))
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		_ = inner.Serve(newOneConn(tlsConn))
	}()
}

// relay sends one request through Sulayi's client and writes the answer.
func (p *proxy) relay(w http.ResponseWriter, r *http.Request, target string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBody+1))
	if err != nil {
		gatewayError(w, http.StatusBadRequest, "refused", "the request body could not be read")
		return
	}
	if len(body) > MaxRequestBody {
		gatewayError(w, http.StatusRequestEntityTooLarge, "refused",
			fmt.Sprintf("request bodies over %d bytes are not relayed", MaxRequestBody))
		return
	}
	header := make(map[string][]string, len(r.Header))
	strip := p.strip
	if named := r.Header.Values("Connection"); len(named) > 0 {
		strip = make(map[string]bool, len(p.strip)+4)
		for k, v := range p.strip {
			strip[k] = v
		}
		for _, v := range named {
			for _, n := range strings.Split(v, ",") {
				strip[http.CanonicalHeaderKey(strings.TrimSpace(n))] = true
			}
		}
	}
	for k, vs := range r.Header {
		if strip[http.CanonicalHeaderKey(k)] {
			continue
		}
		header[k] = append([]string(nil), vs...)
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	ex, err := p.send(ctx, r.Method, target, header, body)
	if err != nil {
		status, kind := classify(ctx, err)
		gatewayError(w, status, kind, err.Error())
		return
	}
	if ex.Response == nil {
		gatewayError(w, http.StatusBadGateway, "error", "the target sent no response")
		return
	}
	out := w.Header()
	for k, vs := range ex.Response.Header {
		ck := http.CanonicalHeaderKey(k)
		if ck == "Content-Length" || ck == "Content-Encoding" || containsFold(hopByHop, ck) {
			continue
		}
		for _, v := range vs {
			out.Add(k, v)
		}
	}
	if ex.Response.BodyTruncated {
		out.Set(HeaderTruncated, "true")
	}
	out.Set("Content-Length", strconv.Itoa(len(ex.Response.Body)))
	w.WriteHeader(ex.Response.Status)
	if r.Method != http.MethodHead {
		_, _ = w.Write(ex.Response.Body)
	}
}

// classify maps a client error to what a proxy answers: 403 for a request
// Sulayi refused, 429 for one it did not send because a budget was spent, 504
// for one that timed out and 502 for anything the target did.
//
// What Sulayi did not send is answered with a 4xx, never a 5xx: an engine reads
// a 5xx as the target failing, and Schemathesis reported a server error on
// every crAPI operation it asked about after its share was spent.
func classify(ctx context.Context, err error) (int, string) {
	var (
		refused *httpx.ErrRefused
		scope   *httpx.ErrOutOfScope
		spent   *httpx.ErrBudgetExceeded
		notSent *httpx.ErrNotSent
	)
	switch {
	case errors.As(err, &refused), errors.As(err, &scope):
		return http.StatusForbidden, "refused"
	case errors.As(err, &spent), errors.As(err, &notSent):
		return http.StatusTooManyRequests, "not-sent"
	case ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded):
		return http.StatusGatewayTimeout, "timeout"
	}
	return http.StatusBadGateway, "error"
}

func gatewayError(w http.ResponseWriter, status int, kind, msg string) {
	w.Header().Set(HeaderGateway, kind)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, "sulayi gateway: "+msg+"\n")
}

func containsFold(list []string, s string) bool {
	for _, v := range list {
		if strings.EqualFold(v, s) {
			return true
		}
	}
	return false
}

// bufferedConn reads what the server had already buffered before the tunnel
// was hijacked, then the connection.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// oneConn is a listener that yields one connection and then waits for it to
// close, so an http.Server can serve a single tunnel.
type oneConn struct {
	mu   sync.Mutex
	c    net.Conn
	done chan struct{}
}

func newOneConn(c net.Conn) *oneConn {
	o := &oneConn{done: make(chan struct{})}
	o.c = &closeNotify{Conn: c, once: &sync.Once{}, done: o.done}
	return o
}

func (o *oneConn) Accept() (net.Conn, error) {
	o.mu.Lock()
	c := o.c
	o.c = nil
	o.mu.Unlock()
	if c != nil {
		return c, nil
	}
	<-o.done
	return nil, net.ErrClosed
}

func (o *oneConn) Close() error   { return nil }
func (o *oneConn) Addr() net.Addr { return pipeAddr{} }

type closeNotify struct {
	net.Conn
	once *sync.Once
	done chan struct{}
}

func (c *closeNotify) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}
