package check

import (
	"context"
	"crypto/tls"
	"testing"
	"time"

	"github.com/jaylordibe/sulayi/internal/httpx"
	"github.com/jaylordibe/sulayi/internal/model"
)

type fakeHandshaker map[uint16]httpx.TLSHandshake

func (f fakeHandshaker) Handshake(_ context.Context, _ string, minVersion, _ uint16, _ string) (httpx.TLSHandshake, error) {
	return f[minVersion], nil
}

var tlsNow = time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)

func ids(fs []model.Finding) map[string]bool {
	out := map[string]bool{}
	for _, f := range fs {
		out[f.Parameter] = true
	}
	return out
}

func TestTLSConfiguration(t *testing.T) {
	good := httpx.TLSHandshake{Completed: true, Version: "TLS 1.3", NotAfter: tlsNow.AddDate(1, 0, 0)}
	refused := httpx.TLSHandshake{Failure: "protocol version not supported"}
	for name, tc := range map[string]struct {
		h    fakeHandshaker
		want []string
	}{
		"clean": {fakeHandshaker{tls.VersionTLS12: good, tls.VersionTLS10: refused, tls.VersionTLS11: refused}, nil},
		"legacy": {fakeHandshaker{tls.VersionTLS12: good, tls.VersionTLS10: {Completed: true, CipherSuite: "x"},
			tls.VersionTLS11: refused}, []string{"legacy-protocol"}},
		"invalid": {fakeHandshaker{tls.VersionTLS12: {Completed: true, VerifyError: "unknown authority",
			NotAfter: tlsNow.AddDate(1, 0, 0)}, tls.VersionTLS10: refused, tls.VersionTLS11: refused},
			[]string{"certificate-invalid"}},
		"expiring": {fakeHandshaker{tls.VersionTLS12: {Completed: true, NotAfter: tlsNow.AddDate(0, 0, 10)},
			tls.VersionTLS10: refused, tls.VersionTLS11: refused}, []string{"certificate-expiring"}},
		"no modern": {fakeHandshaker{tls.VersionTLS12: refused, tls.VersionTLS10: refused, tls.VersionTLS11: refused},
			[]string{"no-modern-tls"}},
	} {
		rows, fs := TLSConfiguration(context.Background(), tc.h, "https://app.test", func() time.Time { return tlsNow })
		if len(rows) != 1 || rows[0].Disposition != model.DispositionExecuted {
			t.Errorf("%s: rows %+v", name, rows)
		}
		got := ids(fs)
		if len(got) != len(tc.want) {
			t.Errorf("%s: findings %v, want %v", name, got, tc.want)
		}
		for _, w := range tc.want {
			if !got[w] {
				t.Errorf("%s: missing %s", name, w)
			}
		}
		for _, f := range fs {
			if f.State != model.StateConfirmed || f.CheckID != TLSConfigurationID {
				t.Errorf("%s: %+v", name, f)
			}
		}
	}
}

// A plain-http target has no TLS to assess, and says so rather than passing.
func TestAPlainHTTPTargetIsUntestedNotClean(t *testing.T) {
	rows, fs := TLSConfiguration(context.Background(), fakeHandshaker{}, "http://app.test", time.Now)
	if len(fs) != 0 || len(rows) != 1 || rows[0].Disposition != model.DispositionUntested {
		t.Errorf("%+v %+v", rows, fs)
	}
}
