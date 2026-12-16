// Package catalog is the one list of weakness classes a reader of a Sulayi
// report may reasonably expect an assessment to consider, with the standards
// each maps to and the checks that assess it.
//
// It is the single source for the report's not-assessed list: a class is
// named there unless a check covering it executed, and a class a check covers
// only in part is named with what was not looked at. Adding a check means
// adding its id to the classes it assesses; a test fails when a registered
// check maps to no class, or claims a CWE no class carries (T1, D9).
//
// It is a leaf: standard library only, so every package can use it.
package catalog

import (
	"fmt"
	"strings"
)

// Class is one weakness class.
type Class struct {
	// ID is the class's primary CWE identifier, or empty for a class CWE
	// does not name well (business logic, tenant isolation).
	ID string
	// Name is what a reader calls the class.
	Name string
	// OWASP is the OWASP API Security Top 10 2023 item, or the OWASP Top 10
	// 2021 item for a class the API list does not carry.
	OWASP string
	// WSTG are OWASP Web Security Testing Guide test identifiers, as the
	// guide's current edition numbers them.
	WSTG []string
	// Checks are the ids of the native checks that assess the class.
	Checks []string
	// Partial, when set, says what an executed check of this class did not
	// look at. The class then stays in the not-assessed list with this
	// qualifier instead of leaving it.
	Partial string
	// RunQualified marks a class whose extent depends on what the run
	// declared — which resources, identities and roles. It is always listed,
	// and the engine qualifies it with what was actually verified.
	RunQualified bool
}

// Label is the class as the report writes it.
func (c Class) Label() string {
	if c.ID == "" {
		return c.Name
	}
	return c.ID + " " + c.Name
}

// getOnly is the qualifier shared by the injection checks (ADR-0023).
const getOnly = " — assessed only in query and path parameters of GET operations; request bodies, " +
	"headers and other methods were not tested"

// Classes is the catalogue, in the order the report lists it.
var Classes = []Class{
	{ID: "CWE-306", Name: "missing authentication for a protected operation",
		OWASP: "API2:2023 Broken Authentication", WSTG: []string{"WSTG-ATHN-04"},
		Checks: []string{"declared-auth-not-enforced"},
		Partial: " — assessed only for operations a specification, access policy or framework adapter " +
			"declares as requiring authentication"},
	{ID: "CWE-284", Name: "broken access control (object level, BOLA/IDOR)",
		OWASP: "API1:2023 Broken Object Level Authorization", WSTG: []string{"WSTG-ATHZ-04"},
		Checks: []string{"cross-owner-resource-read", "cross-owner-resource-write"}, RunQualified: true},
	{ID: "CWE-285", Name: "broken function-level authorization",
		OWASP: "API5:2023 Broken Function Level Authorization", WSTG: []string{"WSTG-ATHZ-02", "WSTG-ATHZ-03"},
		Checks: []string{"cross-role-read"}, RunQualified: true},
	{ID: "CWE-639", Name: "authorization bypass through user-controlled key",
		OWASP: "API1:2023 Broken Object Level Authorization", WSTG: []string{"WSTG-ATHZ-04"},
		Checks: []string{"cross-owner-resource-read", "cross-owner-resource-write"}, RunQualified: true},
	{ID: "CWE-89", Name: "SQL injection", OWASP: "A03:2021 Injection", WSTG: []string{"WSTG-INPV-05"},
		Checks: []string{"sql-injection-boolean"}, Partial: getOnly},
	{ID: "CWE-79", Name: "cross-site scripting", OWASP: "A03:2021 Injection",
		WSTG: []string{"WSTG-INPV-01", "WSTG-INPV-02", "WSTG-CLNT-01"}, Checks: []string{"reflected-xss"},
		Partial: " — reflected only, in query and path parameters of GET operations; stored and " +
			"DOM-based XSS and request bodies were not tested"},
	{ID: "CWE-1336", Name: "server-side template injection", OWASP: "A03:2021 Injection",
		WSTG: []string{"WSTG-INPV-18"}, Checks: []string{"template-injection"}, Partial: getOnly},
	{ID: "CWE-601", Name: "open redirect", OWASP: "A01:2021 Broken Access Control",
		WSTG: []string{"WSTG-CLNT-04"}, Checks: []string{"open-redirect"}, Partial: getOnly},
	{ID: "CWE-942", Name: "permissive cross-origin resource sharing",
		OWASP: "API8:2023 Security Misconfiguration", WSTG: []string{"WSTG-CLNT-07"},
		Checks: []string{"cors-credentialed-origin"},
		Partial: " — assessed only for credentialed reflection of an arbitrary origin on signed-in " +
			"GET operations"},
	{ID: "CWE-209", Name: "error messages disclosing internals",
		OWASP: "API8:2023 Security Misconfiguration", WSTG: []string{"WSTG-ERRH-01", "WSTG-ERRH-02"},
		Checks: []string{"stack-trace-disclosure"},
		Partial: " — assessed only for stack traces provoked through query and path parameters of GET " +
			"operations"},
	{ID: "CWE-918", Name: "server-side request forgery", OWASP: "API7:2023 Server Side Request Forgery",
		WSTG: []string{"WSTG-INPV-19"}},
	{ID: "CWE-22", Name: "path traversal", OWASP: "A01:2021 Broken Access Control",
		WSTG: []string{"WSTG-ATHZ-01"}},
	{ID: "CWE-352", Name: "cross-site request forgery", OWASP: "A01:2021 Broken Access Control",
		WSTG: []string{"WSTG-SESS-05"}},
	{ID: "CWE-770", Name: "missing rate limiting", OWASP: "API4:2023 Unrestricted Resource Consumption",
		WSTG: []string{"WSTG-BUSL-05"}},
	{ID: "CWE-915", Name: "mass assignment", OWASP: "API3:2023 Broken Object Property Level Authorization",
		WSTG: []string{"WSTG-INPV-20"}},
	{Name: "business logic and workflow abuse", OWASP: "API6:2023 Unrestricted Access to Sensitive Business Flows",
		WSTG: []string{"WSTG-BUSL-01", "WSTG-BUSL-06"}},
	{Name: "multi-tenant isolation", OWASP: "API1:2023 Broken Object Level Authorization",
		WSTG: []string{"WSTG-ATHZ-04"}},
	{ID: "CWE-78", Name: "OS command injection", OWASP: "A03:2021 Injection", WSTG: []string{"WSTG-INPV-12"}},
	{ID: "CWE-943", Name: "NoSQL injection", OWASP: "A03:2021 Injection", WSTG: []string{"WSTG-INPV-05"}},
	{ID: "CWE-611", Name: "XML external entities", OWASP: "A05:2021 Security Misconfiguration",
		WSTG: []string{"WSTG-INPV-07"}},
	{ID: "CWE-434", Name: "unrestricted file upload", OWASP: "A04:2021 Insecure Design",
		WSTG: []string{"WSTG-BUSL-08", "WSTG-BUSL-09"}},
	{ID: "CWE-613", Name: "session not invalidated on sign-out or expiry", OWASP: "API2:2023 Broken Authentication",
		WSTG: []string{"WSTG-SESS-06", "WSTG-SESS-07"}},
	{ID: "CWE-347", Name: "token signature not verified (JWT forgery)", OWASP: "API2:2023 Broken Authentication",
		WSTG: []string{"WSTG-SESS-10"}},
	{ID: "CWE-362", Name: "race conditions", OWASP: "API6:2023 Unrestricted Access to Sensitive Business Flows",
		WSTG: []string{"WSTG-BUSL-04"}},
	{ID: "CWE-693", Name: "missing security response headers", OWASP: "API8:2023 Security Misconfiguration",
		WSTG: []string{"WSTG-CONF-07", "WSTG-CONF-12", "WSTG-CLNT-09"}},
	{ID: "CWE-614", Name: "session cookie without Secure or HttpOnly", OWASP: "API8:2023 Security Misconfiguration",
		WSTG: []string{"WSTG-SESS-02"}},
	{ID: "CWE-327", Name: "weak transport security (deprecated TLS, a certificate that does not verify or is expiring)",
		OWASP: "API8:2023 Security Misconfiguration", WSTG: []string{"WSTG-CRYP-01"},
		Checks: []string{"tls-configuration"},
		Partial: " — assessed only for the target's own origin, for TLS 1.0 and 1.1 with the cipher suites Go " +
			"offers, and for the leaf certificate; weak cipher suites within TLS 1.2 are not enumerated"},
	{ID: "CWE-1395", Name: "known vulnerable component or misconfiguration (CVE/technology templates)",
		OWASP: "A06:2021 Vulnerable and Outdated Components", WSTG: []string{"WSTG-INFO-08"}},
}

// ByID returns the class with a CWE identifier.
func ByID(id string) (Class, bool) {
	for _, c := range Classes {
		if c.ID == id && id != "" {
			return c, true
		}
	}
	return Class{}, false
}

// Label returns the report label of the class with a CWE identifier. It
// panics on an unknown id: every caller names a class from this file, and a
// typo must fail a test, not print an empty line in a report.
func Label(id string) string {
	c, ok := ByID(id)
	if !ok {
		panic("catalog: no class " + id)
	}
	return c.Label()
}

// NotAssessed lists every class no executed check fully covered, in catalogue
// order. executed holds the ids of checks that executed on at least one
// operation; a check that was registered and then blocked assessed nothing.
func NotAssessed(executed map[string]bool) []string {
	var out []string
	for _, c := range Classes {
		ran := false
		for _, id := range c.Checks {
			ran = ran || executed[id]
		}
		switch {
		case !ran, c.RunQualified:
			out = append(out, c.Label())
		case c.Partial != "":
			out = append(out, c.Label()+c.Partial)
		}
	}
	return out
}

// Markdown renders the catalogue as the table docs/coverage.md carries. That
// file is generated from this one and a test keeps them equal; edit the
// catalogue and run `go test ./internal/catalog -update`.
func Markdown() string {
	var b strings.Builder
	b.WriteString("<!-- Generated from internal/catalog/catalog.go by `go test ./internal/catalog -update`. Do not edit. -->\n\n")
	b.WriteString("# Weakness classes\n\n")
	b.WriteString("Every class a Sulayi report accounts for. A report names each class no check in that run\n")
	b.WriteString("assessed, under `classesNotAssessed`, and names a class a check covers only in part with\n")
	b.WriteString("what was not looked at. \"—\" in Checks means Sulayi does not assess the class natively.\n\n")
	b.WriteString("| Class | OWASP | WSTG | Checks | Extent |\n|---|---|---|---|---|\n")
	for _, c := range Classes {
		checks := "—"
		if len(c.Checks) > 0 {
			checks = "`" + strings.Join(c.Checks, "`, `") + "`"
		}
		extent := ""
		switch {
		case len(c.Checks) == 0:
			extent = "not assessed"
		case c.RunQualified:
			extent = "only the fixtures, identities and roles a run declares"
		case c.Partial != "":
			extent = strings.TrimPrefix(c.Partial, " — ")
		default:
			extent = "assessed"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s |\n", c.Label(), c.OWASP, strings.Join(c.WSTG, ", "), checks, extent)
	}
	return b.String()
}
