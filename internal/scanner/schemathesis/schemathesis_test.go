package schemathesis

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

func invoke(t *testing.T, profile model.Profile, ca bool) (scanner.Invocation, string) {
	t.Helper()
	dir := t.TempDir()
	spec := filepath.Join(t.TempDir(), "api.yaml")
	if err := os.WriteFile(spec, []byte("openapi: 3.0.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	w := scanner.Workspace{Dir: dir}
	if ca {
		w.CACert = filepath.Join(dir, scanner.CACertFile)
	}
	inv, err := (Engine{}).Invocation(scanner.Target{BaseURL: "https://api.test", SpecPath: spec, Profile: profile},
		scanner.Settings{}, engines.Resolved{}, w)
	if err != nil {
		t.Fatal(err)
	}
	return inv, strings.Join(inv.Run.Args, " ")
}

// Schemathesis is pointed at the gateway, reads the document read-only, and
// generates reads only unless the profile is aggressive.
func TestInvocation(t *testing.T) {
	inv, args := invoke(t, model.ProfileStandard, true)
	for _, want := range []string{"run /spec/openapi.yaml", "--url https://api.test",
		"--proxy " + scanner.GatewayProxyURL, "--include-method GET", "--include-method HEAD",
		"--tls-verify /work/" + scanner.CACertFile, "--report-junit-path /work/junit.xml",
		"--seed", "--generation-deterministic"} {
		if !strings.Contains(args, want) {
			t.Errorf("missing %q in %s", want, args)
		}
	}
	if strings.Contains(args, "stateful") {
		t.Errorf("the stateful phase runs under standard: %s", args)
	}
	if len(inv.Run.Mounts) != 2 || !inv.Run.Mounts[1].ReadOnly || !inv.Run.ReadOnlyRoot {
		t.Errorf("mounts %+v", inv.Run.Mounts)
	}
	if _, aggressive := invoke(t, model.ProfileAggressive, false); strings.Contains(aggressive, "--include-method") ||
		!strings.Contains(aggressive, "stateful") || strings.Contains(aggressive, "--tls-verify") {
		t.Errorf("aggressive: %s", aggressive)
	}
	if _, err := (Engine{}).Invocation(scanner.Target{BaseURL: "http://x"}, scanner.Settings{},
		engines.Resolved{}, scanner.Workspace{Dir: t.TempDir()}); err == nil {
		t.Error("invoked without a document")
	}
}

const report = `<?xml version="1.0" encoding="utf-8"?>
<testsuites><testsuite name="schemathesis" tests="2" failures="1" errors="1">
<testcase name="GET /items"><failure type="failure" message="Server error">Server error

[500] Internal Server Error: stack trace here</failure></testcase>
<testcase name="POST /items"><error message="Network error"/></testcase>
<testcase name="GET /health"/>
</testsuite></testsuites>`

func TestNormalize(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, junitFile), []byte(report), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := (Engine{}).Normalize(nil, scanner.Workspace{Dir: dir}, scanner.Provenance{}, scanner.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if len(n.Observations) != 1 {
		t.Fatalf("observations %+v", n.Observations)
	}
	o := n.Observations[0]
	if o.RuleID != "not_a_server_error" || o.Location != "GET /items" || !strings.Contains(o.Evidence, "[500]") {
		t.Errorf("observation %+v", o)
	}
	if !n.Partial || len(n.Covered) != 0 {
		t.Errorf("an operation that errored left the run partial=%v covered=%v", n.Partial, n.Covered)
	}
	if _, err := (Engine{}).Normalize(nil, scanner.Workspace{Dir: t.TempDir()}, scanner.Provenance{},
		scanner.Settings{}); err == nil {
		t.Error("a missing report was accepted")
	}
}
