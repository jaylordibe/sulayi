package scope

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

func mustPolicy(t *testing.T, entries []Entry, allowPrivate bool) *Policy {
	t.Helper()
	p, err := New(entries, allowPrivate)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return p
}

// The default must deny loopback. Tests that need loopback opt in explicitly;
// without this test, a permissive default could ship because every other test
// demanded it.
func TestDefaultDeniesLoopback(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "localhost", Ports: []int{3000}}}, false)
	if d := p.checkAddr(netip.MustParseAddr("127.0.0.1"), p.allowPrivate); d.Allowed {
		t.Fatalf("loopback allowed by default: %s", d.Reason)
	}
	if d := p.checkAddr(netip.MustParseAddr("::1"), p.allowPrivate); d.Allowed {
		t.Fatalf("IPv6 loopback allowed by default: %s", d.Reason)
	}
}

func TestAllowPrivatePermitsLoopback(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "localhost", Ports: []int{3000}}}, true)
	if d := p.checkAddr(netip.MustParseAddr("127.0.0.1"), p.allowPrivate); !d.Allowed {
		t.Fatalf("loopback denied with allowPrivate: %s", d.Reason)
	}
}

// Metadata must stay denied even when the operator allows private addresses,
// which is the normal configuration for local assessment.
func TestMetadataDeniedEvenWithPrivateAllowed(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "example.test"}}, true)
	for _, addr := range []string{
		"169.254.169.254", // AWS/Azure/GCP
		"100.100.100.200", // Alibaba
		"192.0.0.192",     // Oracle
		"fd00:ec2::254",   // AWS over IPv6
	} {
		if d := p.checkAddr(netip.MustParseAddr(addr), p.allowPrivate); d.Allowed {
			t.Errorf("metadata address %s allowed: %s", addr, d.Reason)
		}
	}
}

// An IPv4-mapped IPv6 address reaches the IPv4 address, so it must be evaluated
// as one.
func TestIPv4MappedIPv6IsUnmapped(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "example.test"}}, true)
	if d := p.checkAddr(netip.MustParseAddr("::ffff:169.254.169.254"), p.allowPrivate); d.Allowed {
		t.Fatalf("IPv4-mapped metadata address allowed: %s", d.Reason)
	}
}

// NAT64, 6to4 and Teredo all embed IPv4 addresses and can therefore reach
// metadata.
func TestTransitionRangesDenied(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "example.test"}}, true)
	for _, addr := range []string{
		"64:ff9b::a9fe:a9fe", // NAT64-embedded 169.254.169.254
		"2002:a9fe:a9fe::1",  // 6to4
		"2001:0:1::1",        // Teredo
	} {
		if d := p.checkAddr(netip.MustParseAddr(addr), p.allowPrivate); d.Allowed {
			t.Errorf("transition address %s allowed: %s", addr, d.Reason)
		}
	}
}

// 0.0.0.0 routes to loopback on Linux and must not be treated as public.
func TestUnspecifiedAddressDenied(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "example.test"}}, false)
	for _, addr := range []string{"0.0.0.0", "::"} {
		if d := p.checkAddr(netip.MustParseAddr(addr), p.allowPrivate); d.Allowed {
			t.Errorf("unspecified address %s allowed: %s", addr, d.Reason)
		}
	}
}

func TestHostAllowlistIsExact(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "api.example.com"}}, false)
	cases := map[string]bool{
		"https://api.example.com/x":          true,
		"https://api.example.com./x":         true, // trailing dot normalizes
		"https://API.EXAMPLE.COM/x":          true, // case normalizes
		"https://evil.com/x":                 false,
		"https://api.example.com.evil.com/x": false, // suffix confusion
		"https://sub.api.example.com/x":      false,
	}
	for raw, want := range cases {
		if got := p.CheckURL(raw).Allowed; got != want {
			t.Errorf("CheckURL(%q) = %v, want %v", raw, got, want)
		}
	}
}

func TestWildcardMatchesExactlyOneLabel(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "*.example.com"}}, false)
	cases := map[string]bool{
		"https://api.example.com/":    true,
		"https://a.b.example.com/":    false, // two labels
		"https://example.com/":        false, // the apex is not covered
		"https://api.example.com.co/": false,
	}
	for raw, want := range cases {
		if got := p.CheckURL(raw).Allowed; got != want {
			t.Errorf("CheckURL(%q) = %v, want %v", raw, got, want)
		}
	}
}

// An entry for https://host must not authorize a different port on that host,
// which could be an internal service.
func TestPortIsPartOfScope(t *testing.T) {
	p := mustPolicy(t, []Entry{{Scheme: "https", Host: "api.example.com"}}, false)
	if p.CheckURL("https://api.example.com:9200/").Allowed {
		t.Error("non-default port allowed by a default-port entry")
	}
	if !p.CheckURL("https://api.example.com/").Allowed {
		t.Error("default https port denied")
	}
	if p.CheckURL("http://api.example.com/").Allowed {
		t.Error("http allowed by an https-only entry")
	}
}

func TestExplicitPortsAreHonoured(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "localhost", Ports: []int{3000, 5173}}}, true)
	if !p.CheckURL("http://localhost:3000/").Allowed {
		t.Error("configured port 3000 denied")
	}
	if p.CheckURL("http://localhost:8080/").Allowed {
		t.Error("unconfigured port 8080 allowed")
	}
}

func TestPathPrefixConfinesGrant(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "api.example.com", PathPrefix: "/v2/"}}, false)
	if !p.CheckURL("https://api.example.com/v2/users").Allowed {
		t.Error("in-prefix path denied")
	}
	if p.CheckURL("https://api.example.com/admin").Allowed {
		t.Error("out-of-prefix path allowed")
	}
}

// Credentials embedded in a URL would be sent to whatever host follows and are a
// common way to disguise a target.
func TestEmbeddedCredentialsRefused(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "api.example.com"}}, false)
	if p.CheckURL("https://user:pass@api.example.com/").Allowed {
		t.Error("url with embedded credentials allowed")
	}
}

func TestNonHTTPSchemesRefused(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "api.example.com"}}, false)
	for _, raw := range []string{
		"file:///etc/passwd",
		"gopher://api.example.com/",
		"ftp://api.example.com/",
	} {
		if p.CheckURL(raw).Allowed {
			t.Errorf("scheme allowed for %q", raw)
		}
	}
}

func TestOutOfScopeHostsAreRecordedNotContacted(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "api.example.com"}}, false)
	p.CheckURL("https://tracker.evil.com/beacon")
	hosts := p.OutOfScopeHosts()
	if len(hosts) != 1 || hosts[0] != "tracker.evil.com" {
		t.Fatalf("out-of-scope hosts = %v, want [tracker.evil.com]", hosts)
	}
}

func TestNewRejectsEmptyAllowlist(t *testing.T) {
	if _, err := New(nil, false); err == nil {
		t.Fatal("empty allowlist accepted; scope must fail closed")
	}
}

func TestNewRejectsMalformedEntries(t *testing.T) {
	if _, err := New([]Entry{{Host: ""}}, false); err == nil {
		t.Error("empty host accepted")
	}
	if _, err := New([]Entry{{Host: "x.com", Ports: []int{0}}}, false); err == nil {
		t.Error("port 0 accepted")
	}
	if _, err := New([]Entry{{Host: "x.com", Scheme: "gopher"}}, false); err == nil {
		t.Error("unsupported scheme accepted")
	}
}

// CheckURL is called from every assessment goroutine, so an unsynchronised
// recorded-hosts map is a concurrent-write crash rather than a data-quality
// problem. Run with -race.
func TestConcurrentCheckURLIsSafe(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "api.example.com"}}, false)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				p.CheckURL(fmt.Sprintf("https://out-%d-%d.example.net/", n, j))
				p.CheckURL("https://api.example.com/ok")
				p.checkAddr(netip.MustParseAddr("93.184.216.34"), p.allowPrivate)
			}
		}(i)
	}
	wg.Wait()
	if got := len(p.OutOfScopeHosts()); got != 16*200 {
		t.Errorf("recorded %d out-of-scope hosts, want %d", got, 16*200)
	}
}

// A refusal must name what actually failed.
//
// Reporting "host is not in scope" when the host matched and the port did not
// sends an operator looking in the wrong place — and scope refusals are the
// first messages anyone hits, on their own machine, against a target they can
// see is running. Found during the release readiness gate.
func TestRefusalSaysWhatActuallyFailed(t *testing.T) {
	p, err := New([]Entry{{Host: "127.0.0.1", Ports: []int{9}}}, true)
	if err != nil {
		t.Fatal(err)
	}

	// Same host, different port: the port is the problem.
	d := p.CheckURL("http://127.0.0.1:8771/openapi.json")
	if d.Allowed {
		t.Fatal("a port outside the scope entry was allowed")
	}
	if !strings.Contains(d.Reason, "the host is allowed but this scheme, port or path is not") {
		t.Errorf("a port mismatch was reported as a host mismatch: %q", d.Reason)
	}
	if !strings.Contains(d.Reason, "8771") {
		t.Errorf("the refusal does not name the port that was refused: %q", d.Reason)
	}

	// A genuinely different host still says so.
	d = p.CheckURL("http://example.test:9/x")
	if d.Allowed {
		t.Fatal("an out-of-scope host was allowed")
	}
	if !strings.Contains(d.Reason, `host "example.test" is not in scope`) {
		t.Errorf("a host mismatch was not reported as one: %q", d.Reason)
	}

	// Both forms tell the operator what IS in scope, so the fix is obvious.
	for _, r := range []string{
		p.CheckURL("http://127.0.0.1:8771/").Reason,
		p.CheckURL("http://example.test:9/").Reason,
	} {
		if !strings.Contains(r, "In scope:") {
			t.Errorf("the refusal does not say what is in scope: %q", r)
		}
	}
}

// A path prefix confines by whole segments, and a path the server would
// normalise out of the subtree is never inside it, however it is spelled.
func TestPathPrefixCannotBeEscaped(t *testing.T) {
	p := mustPolicy(t, []Entry{{Host: "api.example.com", PathPrefix: "/api"}}, false)
	for _, ok := range []string{
		"https://api.example.com/api",
		"https://api.example.com/api/",
		"https://api.example.com/api/users/1",
		"https://api.example.com/api/a%20b",
	} {
		if !p.CheckURL(ok).Allowed {
			t.Errorf("%s denied; it is inside the prefix", ok)
		}
	}
	for _, escape := range []string{
		"https://api.example.com/apiv2",
		"https://api.example.com/api/../admin",
		"https://api.example.com/api/./../admin",
		"https://api.example.com/api/%2e%2e/admin",
		"https://api.example.com/api/%2E%2E/admin",
		"https://api.example.com/api/.%2e/admin",
		"https://api.example.com/api/..%2fadmin",
		"https://api.example.com/api/..%5cadmin",
		"https://api.example.com/api/..\\admin",
		"https://api.example.com/api/%zz",
	} {
		if p.CheckURL(escape).Allowed {
			t.Errorf("%s allowed; it leaves the /api subtree", escape)
		}
	}
}

// D13: private addressing covers the target and hosts named exactly, never a
// host matched only by a wildcard. An in-scope public name whose DNS points
// into the operator's network is refused.
func TestPrivateAddressesOnlyForExactlyListedHosts(t *testing.T) {
	p, err := New([]Entry{{Host: "localhost"}, {Host: "auth.example.com"}, {Host: "*.cdn.example.com"}}, true)
	if err != nil {
		t.Fatal(err)
	}
	private := netip.MustParseAddr("10.0.0.7")
	if d := p.CheckDial("localhost", netip.MustParseAddr("127.0.0.1")); !d.Allowed {
		t.Errorf("target loopback refused: %s", d.Reason)
	}
	if d := p.CheckDial("AUTH.example.com.", private); !d.Allowed {
		t.Errorf("an exactly listed host was refused a private address: %s", d.Reason)
	}
	d := p.CheckDial("evil.cdn.example.com", private)
	if d.Allowed {
		t.Fatal("a wildcard-matched host reached a private address")
	}
	if !strings.Contains(d.Reason, "wildcard") {
		t.Errorf("reason does not say why: %s", d.Reason)
	}
	if d := p.CheckDial("evil.cdn.example.com", netip.MustParseAddr("93.184.216.34")); !d.Allowed {
		t.Errorf("a wildcard-matched host was refused a public address: %s", d.Reason)
	}
	if d := p.CheckDial("localhost", netip.MustParseAddr("169.254.169.254")); d.Allowed {
		t.Error("metadata reachable through the target")
	}
	off, _ := New([]Entry{{Host: "app.example.com"}}, false)
	if d := off.CheckDial("app.example.com", private); d.Allowed {
		t.Error("private address permitted with private addressing off")
	}
}
