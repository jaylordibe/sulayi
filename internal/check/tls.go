package check

import (
	"context"
	"crypto/tls"
	"net/url"
	"strings"
	"time"

	"github.com/jaylordibe/sulayi/internal/httpx"
	"github.com/jaylordibe/sulayi/internal/model"
)

// TLSConfigurationID is the native transport-security check.
const TLSConfigurationID = "tls-configuration"

// DimensionOrigin is the ledger dimension for work about an origin rather
// than an operation.
const DimensionOrigin = "origin"

// expiringWithin is how close to expiry a certificate is reported.
const expiringWithin = 30 * 24 * time.Hour

// TLSMetadata describes the check. A finding about the certificate carries
// the CWE that names that defect precisely; the class it belongs to is the
// catalogue's transport-security class.
func TLSMetadata() Metadata {
	return Metadata{ID: TLSConfigurationID, Title: "Transport security of the target's origin",
		CWE: []string{"CWE-327"}, OWASP: []string{"API8:2023 Security Misconfiguration"}}
}

// Handshaker is the part of Sulayi's client the TLS check uses.
type Handshaker interface {
	Handshake(ctx context.Context, origin string, minVersion, maxVersion uint16, source string) (httpx.TLSHandshake, error)
}

// TLSConfiguration makes three handshakes to the target's https origin and
// sends no request: one with the modern range, to see what is negotiated and
// whether the certificate verifies; and one each limited to TLS 1.0 and to
// TLS 1.1, to see whether the server still accepts either.
//
// A completed handshake is direct evidence, so what it shows is confirmed. A
// refused legacy handshake shows only that the server declined what Go's TLS
// client offers, which excludes RSA key exchange and 3DES; that limit is
// stated in the ledger rather than read as the protocol being off.
func TLSConfiguration(ctx context.Context, h Handshaker, origin string, now func() time.Time) ([]model.CoverageEntry, []model.Finding) {
	row := model.CoverageEntry{Dimension: DimensionOrigin, Subject: origin, CheckID: TLSConfigurationID,
		IdentityID: model.AnonymousIdentity().ID}
	u, err := url.Parse(origin)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		row.Disposition = model.DispositionUntested
		row.Cause = model.CauseUnsupportedProtocol
		row.Detail = "the target is not served over https, so there is no TLS configuration to assess; " +
			"traffic to it is not encrypted"
		return []model.CoverageEntry{row}, nil
	}

	modern, err := h.Handshake(ctx, origin, tls.VersionTLS12, tls.VersionTLS13, "")
	if err != nil {
		row.Disposition = model.DispositionBlocked
		row.Cause = transportCause(err)
		row.Detail = "no handshake could be made: " + summarize(err)
		return []model.CoverageEntry{row}, nil
	}
	var findings []model.Finding
	add := func(kind, title string, sev model.Severity, cwe, expected, actual, remediation string) {
		findings = append(findings, model.Finding{
			ID:      TLSConfigurationID + ":" + kind + ":" + origin,
			CheckID: TLSConfigurationID, Title: title,
			State: model.StateConfirmed, Severity: sev, Confidence: model.ConfidenceHigh,
			CWE: []string{cwe}, OWASP: []string{"API8:2023 Security Misconfiguration"},
			IdentityID: model.AnonymousIdentity().ID, Parameter: kind,
			Expected: expected, Actual: actual, Remediation: remediation,
			Verification: model.VerificationRecord{Strategy: "direct-observation", Performed: true,
				Result: "the handshake itself is the evidence"},
			Reproduction: []string{"open a TLS connection to " + origin + " as described in Actual"},
		})
	}

	if !modern.Completed {
		add("no-modern-tls", "The server completes no TLS 1.2 or 1.3 handshake", model.SeverityHigh, "CWE-327",
			"a handshake with TLS 1.2 or 1.3", "the handshake failed: "+modern.Failure,
			"enable TLS 1.2 and TLS 1.3 with current cipher suites")
	} else {
		switch {
		case modern.VerifyError != "":
			add("certificate-invalid", "The server's certificate does not verify", model.SeverityMedium, "CWE-295",
				"a certificate that chains to a trusted root and names the host",
				"verifying it failed: "+modern.VerifyError,
				"serve a certificate issued for this host by a publicly trusted authority, with its intermediates")
		case !modern.NotAfter.IsZero() && modern.NotAfter.Sub(now()) < expiringWithin:
			add("certificate-expiring", "The server's certificate expires within 30 days", model.SeverityLow, "CWE-298",
				"a certificate valid for more than 30 days",
				"it expires at "+modern.NotAfter.UTC().Format(time.RFC3339),
				"renew the certificate, and automate its renewal")
		}
	}

	var legacy []string
	var unproven []string
	for _, v := range []struct {
		version uint16
		name    string
	}{{tls.VersionTLS10, "TLS 1.0"}, {tls.VersionTLS11, "TLS 1.1"}} {
		res, err := h.Handshake(ctx, origin, v.version, v.version, "")
		switch {
		case err != nil:
			unproven = append(unproven, v.name+" was not tried: "+summarize(err))
		case res.Completed:
			legacy = append(legacy, v.name+" ("+res.CipherSuite+")")
		}
	}
	if len(legacy) > 0 {
		add("legacy-protocol", "The server accepts deprecated TLS versions", model.SeverityLow, "CWE-327",
			"TLS 1.0 and 1.1 refused (RFC 8996)", "a handshake completed with "+strings.Join(legacy, " and "),
			"disable TLS 1.0 and TLS 1.1")
	}

	row.Disposition = model.DispositionExecuted
	detail := "negotiated " + modern.Version + " " + modern.CipherSuite
	if !modern.Completed {
		detail = "no modern handshake completed"
	}
	if len(unproven) > 0 {
		detail += "; " + strings.Join(unproven, "; ")
		row.Disposition = model.DispositionBlocked
		row.Cause = model.CauseTransportError
	}
	row.Detail = detail + "; legacy versions are tried with Go's cipher suites only, so a server " +
		"accepting them only with RSA key exchange or 3DES is not detected"
	return []model.CoverageEntry{row}, findings
}
