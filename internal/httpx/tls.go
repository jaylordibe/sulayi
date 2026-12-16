package httpx

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"

	"github.com/jaylordibe/sulayi/internal/model"
)

// TLSHandshake is what one handshake established. It holds no key material
// and no certificate body: the leaf's validity and what verifying it said.
type TLSHandshake struct {
	// Completed is true when the server finished the handshake.
	Completed bool
	// Version and CipherSuite are what was negotiated, by name.
	Version     string
	CipherSuite string
	// NotAfter is the leaf certificate's expiry.
	NotAfter time.Time
	// VerifyError is why the chain or the name did not verify, or empty.
	VerifyError string
	// Failure is why the handshake did not complete, or empty.
	Failure string
}

// Handshake opens one TLS connection to an https origin with the given
// protocol range, completes the handshake, verifies the chain and name
// itself, and closes the connection without sending a request.
//
// It is gated as a request is: scope on the URL and on every resolved
// address, the target's health, the budget, pacing and the request log, where
// it appears with method TLS. Nothing about it changes state, so the safety
// guard has nothing to decide.
func (c *Client) Handshake(ctx context.Context, origin string, minVersion, maxVersion uint16, source string) (TLSHandshake, error) {
	if c.opts.Audit != nil && c.auditBroken.Load() {
		return TLSHandshake{}, &ErrNotSent{Err: errors.New("the request log could not be written, so no " +
			"further request is sent")}
	}
	captured := model.CapturedRequest{Method: "TLS", URL: c.red.URL(origin)}
	r := Request{Method: "TLS", URL: origin, Source: source}
	at := c.now()
	res, err := c.handshake(ctx, origin, minVersion, maxVersion)
	ex := model.Exchange{Request: captured}
	if err != nil {
		ex.Err = c.red.Error(err)
	} else {
		// The log has a status for a sent request; a handshake has none.
		ex.Response = &model.CapturedResponse{Elapsed: c.now().Sub(at)}
	}
	c.audit(ctx, r, at, ex, err)
	if err != nil {
		err = c.redactError(err)
	}
	return res, err
}

func (c *Client) handshake(ctx context.Context, origin string, minVersion, maxVersion uint16) (TLSHandshake, error) {
	if c.closed.Load() {
		return TLSHandshake{}, &ErrNotSent{Err: errClosed}
	}
	u, err := url.Parse(origin)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return TLSHandshake{}, &ErrRefused{Method: "TLS", Target: c.red.URL(origin),
			Reason: "a handshake is made only to an https origin"}
	}
	if d := c.policy.CheckURL(origin); !d.Allowed {
		return TLSHandshake{}, &ErrOutOfScope{Target: c.red.URL(origin), Reason: d.Reason}
	}
	h := c.healthOf(origin)
	if reason := h.haltedReason(); reason != "" {
		return TLSHandshake{}, &ErrNotSent{Err: errors.New("the target " + reason)}
	}
	if err := c.budget.take(false); err != nil {
		return TLSHandshake{}, err
	}
	if err := h.wait(ctx); err != nil {
		return TLSHandshake{}, &ErrNotSent{Err: err}
	}
	if err := c.limiter.wait(ctx); err != nil {
		return TLSHandshake{}, &ErrNotSent{Err: err}
	}

	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	raw, err := c.dialContext(hctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return TLSHandshake{}, err
	}
	defer func() { _ = raw.Close() }()

	conn := tls.Client(raw, &tls.Config{
		ServerName: host,
		MinVersion: minVersion,
		MaxVersion: maxVersion,
		// The chain is verified below, so that a certificate problem is a
		// result rather than a handshake that never shows its version.
		InsecureSkipVerify: true, //nolint:gosec // verified explicitly below
	})
	if err := conn.HandshakeContext(hctx); err != nil {
		// The server declining a protocol range is an answer. Anything else —
		// a timeout, a reset, a closed connection — says nothing about what
		// the server accepts, and is an error: the connection was made, so it
		// is not "not sent".
		if refusedHandshake(err) {
			return TLSHandshake{Failure: c.red.String(err.Error())}, nil
		}
		return TLSHandshake{}, fmt.Errorf("the handshake did not finish: %w", err)
	}
	st := conn.ConnectionState()
	out := TLSHandshake{Completed: true, Version: tls.VersionName(st.Version),
		CipherSuite: tls.CipherSuiteName(st.CipherSuite)}
	if len(st.PeerCertificates) > 0 {
		leaf := st.PeerCertificates[0]
		out.NotAfter = leaf.NotAfter
		inter := x509.NewCertPool()
		for _, ic := range st.PeerCertificates[1:] {
			inter.AddCert(ic)
		}
		if _, verr := leaf.Verify(x509.VerifyOptions{DNSName: host, Intermediates: inter,
			CurrentTime: c.now()}); verr != nil {
			out.VerifyError = c.red.String(verr.Error())
		}
	} else {
		out.VerifyError = "the server presented no certificate"
	}
	_ = conn.Close()
	return out, nil
}

// refusedHandshake reports whether a handshake error is the server's answer:
// a TLS alert it sent, a version or cipher it would not agree to, or a reply
// that is not TLS at all.
func refusedHandshake(err error) bool {
	var record tls.RecordHeaderError
	if errors.As(err, &record) {
		return true
	}
	// An alert from the server reaches a client as "remote error: tls: ..."
	// with an unexported type; its text is the only signal, and it is stable.
	msg := err.Error()
	for _, answer := range []string{
		"remote error: tls:",
		"tls: server selected unsupported protocol version",
		"tls: no supported versions",
		"tls: no cipher suite supported",
		"tls: server chose an unconfigured cipher suite",
	} {
		if strings.Contains(msg, answer) {
			return true
		}
	}
	return false
}
