package httpx

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func tlsServer(t *testing.T, minVersion uint16) (*httptest.Server, int) {
	t.Helper()
	var hits int
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	srv.TLS = &tls.Config{MinVersion: minVersion}
	srv.StartTLS()
	t.Cleanup(func() {
		srv.Close()
		if hits != 0 {
			t.Errorf("a handshake sent %d request(s)", hits)
		}
	})
	return srv, portOf(t, strings.Replace(srv.URL, "https://", "http://", 1))
}

// A handshake reports what was negotiated and that a self-signed certificate
// does not verify, sends no request, and is logged and counted like one.
func TestAHandshakeIsGatedLoggedAndSendsNothing(t *testing.T) {
	srv, port := tlsServer(t, tls.VersionTLS12)
	var log []AuditRecord
	c := newClient(t, loopbackPolicy(t, port), func(o *Options) {
		o.MaxRequests = 1
		o.Audit = func(r AuditRecord) error { log = append(log, r); return nil }
	})
	res, err := c.Handshake(context.Background(), srv.URL, tls.VersionTLS12, tls.VersionTLS13, "")
	if err != nil {
		t.Fatal(err)
	}
	if !res.Completed || res.Version != "TLS 1.3" || res.VerifyError == "" || res.NotAfter.IsZero() {
		t.Errorf("%+v", res)
	}
	if len(log) != 1 || log[0].Method != "TLS" || log[0].Outcome != "sent" {
		t.Errorf("log %+v", log)
	}
	if _, err := c.Handshake(context.Background(), srv.URL, tls.VersionTLS12, tls.VersionTLS13, ""); !errors.As(err, new(*ErrBudgetExceeded)) {
		t.Errorf("a handshake past the budget: %v", err)
	}
}

// A server that refuses a protocol range is an answer, not an error.
func TestARefusedLegacyHandshakeIsAnAnswer(t *testing.T) {
	srv, port := tlsServer(t, tls.VersionTLS12)
	c := newClient(t, loopbackPolicy(t, port), nil)
	res, err := c.Handshake(context.Background(), srv.URL, tls.VersionTLS10, tls.VersionTLS10, "")
	if err != nil || res.Completed || res.Failure == "" {
		t.Errorf("%+v, %v", res, err)
	}
}

// Scope and the scheme are enforced before any connection.
func TestAHandshakeOutsideScopeIsNotMade(t *testing.T) {
	srv, _ := tlsServer(t, tls.VersionTLS12)
	c := newClient(t, loopbackPolicy(t, 1), nil)
	if _, err := c.Handshake(context.Background(), srv.URL, tls.VersionTLS12, tls.VersionTLS13, ""); !errors.As(err, new(*ErrOutOfScope)) {
		t.Errorf("out of scope: %v", err)
	}
	if _, err := c.Handshake(context.Background(), "http://127.0.0.1:1", tls.VersionTLS12, tls.VersionTLS13, ""); !errors.As(err, new(*ErrRefused)) {
		t.Errorf("http origin: %v", err)
	}
}

// A server that accepts the connection and never answers has said nothing
// about TLS: that is an error, logged as one, not a refusal.
func TestAStalledHandshakeIsAnErrorNotARefusal(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer c.Close()
			time.Sleep(3 * time.Second)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	var log []AuditRecord
	c := newClient(t, loopbackPolicy(t, port), func(o *Options) {
		o.Audit = func(r AuditRecord) error { log = append(log, r); return nil }
	})
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	res, err := c.Handshake(ctx, fmt.Sprintf("https://127.0.0.1:%d", port), tls.VersionTLS12, tls.VersionTLS13, "")
	if err == nil || res.Failure != "" {
		t.Fatalf("a stalled handshake read as an answer: %+v %v", res, err)
	}
	if len(log) != 1 || log[0].Outcome != "error" {
		t.Errorf("log %+v", log)
	}
}
