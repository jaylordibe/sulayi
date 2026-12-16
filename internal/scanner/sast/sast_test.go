package sast

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// A Semgrep/opengrep --json document.
const sample = `{"results":[
  {"check_id":"go.lang.security.audit.sqli","path":"internal/db/query.go",
   "start":{"line":42},"end":{"line":42},
   "extra":{"message":"Detected string concatenation in a SQL query.",
     "severity":"ERROR","lines":"  db.Query(\"SELECT * FROM t WHERE id=\" + id)",
     "metadata":{"cwe":["CWE-89: Improper Neutralization"],"confidence":"HIGH"}}}],
 "errors":[],"paths":{"scanned":["internal/db/query.go","main.go"]}}`

func normalize(t *testing.T, body string) scanner.Normalized {
	t.Helper()
	n, err := Opengrep().Normalize([]byte(body), scanner.Workspace{Dir: t.TempDir()},
		scanner.Provenance{Engine: "sast", RuleSource: "local rules"}, scanner.Settings{})
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	return n
}

// The engine's own severity scale — ERROR, WARNING, INFO — is a third scale
// again and must not be converted.
func TestNormalizePreservesTheAnalysersScale(t *testing.T) {
	n := normalize(t, sample)
	if len(n.Observations) != 1 {
		t.Fatalf("observations = %d, want 1", len(n.Observations))
	}
	o := n.Observations[0]
	if o.RuleID != "go.lang.security.audit.sqli" {
		t.Errorf("RuleID = %q", o.RuleID)
	}
	if o.SourceSeverity != "ERROR" {
		t.Errorf("SourceSeverity = %q, want the analyser's own value", o.SourceSeverity)
	}
	if o.SourceConfidence != "HIGH" {
		t.Errorf("SourceConfidence = %q", o.SourceConfidence)
	}
	if o.Location != "internal/db/query.go:42" {
		t.Errorf("Location = %q, want file:line", o.Location)
	}
	if !strings.Contains(strings.Join(o.References, ","), "CWE-89") {
		t.Errorf("references = %v", o.References)
	}
}

// The matched source lines are the application's own code, and secrets live in
// source. A report that quotes them copies an application into an artefact
// attached to tickets.
func TestMatchedSourceIsNotImported(t *testing.T) {
	n := normalize(t, sample)
	whole, _ := json.Marshal(n.Observations)
	if strings.Contains(string(whole), "SELECT * FROM t") {
		t.Fatalf("the matched source lines were imported: %s", whole)
	}
}

// A source observation is not runtime proof, and the limitation must say so.
func TestStaticFindingsAreNotRuntimeProof(t *testing.T) {
	n := normalize(t, sample)
	if !mentions(n.Limitations, "not evidence that anything is reachable or exploitable at runtime") {
		t.Errorf("the static/runtime distinction is not stated: %v", n.Limitations)
	}
}

// Registry rule identifiers would fetch over the network and, for Semgrep, turn
// telemetry on. Only local paths are accepted.
func TestRegistryRuleSourcesAreRefused(t *testing.T) {
	for _, rules := range []string{ // sulayi:refuses-registry
		"p/default", "r/go", "auto", "https://example.test/rules.yaml", // sulayi:refuses-registry
	} {
		_, err := Semgrep().Invocation(
			scanner.Target{SourceRoot: t.TempDir(), Profile: model.ProfileStandard},
			scanner.Settings{RuleSource: rules},
			artefact(t), scanner.Workspace{})
		if err == nil {
			t.Errorf("the registry rule source %q was accepted", rules)
			continue
		}
		if !strings.Contains(err.Error(), "local") {
			t.Errorf("the refusal of %q does not explain itself: %v", rules, err)
		}
	}
}

// No rules at all is refused rather than defaulting to a registry.
func TestNoRulesIsRefused(t *testing.T) {
	why := Opengrep().Prerequisite(scanner.Target{SourceRoot: t.TempDir()}, scanner.Settings{})
	if why == "" {
		t.Fatal("a scan with no rules was considered runnable, so the analyser would choose its own")
	}
	if !strings.Contains(why, "ships none") {
		t.Errorf("the reason does not explain itself: %v", why)
	}
	// And the invocation refuses it too, should anything reach it.
	if _, err := Semgrep().Invocation(scanner.Target{SourceRoot: t.TempDir()},
		scanner.Settings{}, artefact(t), scanner.Workspace{Dir: t.TempDir()}); err == nil {
		t.Fatal("an invocation with no rules was built")
	}
}

// Telemetry is off and no network call is made, whichever binary is installed.
func TestInvocationDisablesTelemetryAndNetwork(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(rules, []byte("rules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	inv, err := Opengrep().Invocation(
		scanner.Target{SourceRoot: t.TempDir(), Profile: model.ProfileStandard},
		scanner.Settings{RuleSource: rules},
		artefact(t), scanner.Workspace{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("invocation: %v", err)
	}
	// opengrep has no telemetry to disable and no --disable-version-check: it
	// removed the feature rather than making it configurable. Asserting those
	// flags here asserted a bug, and the real binary rejected the invocation
	// outright. What must hold for opengrep is structured output and no network
	// behaviour it does not need.
	args := strings.Join(inv.Run.Args, " ")
	if !strings.Contains(args, "--json") {
		t.Errorf("the invocation omits --json: %s", args)
	}
	for _, absent := range []string{"--metrics", "--disable-version-check"} {
		if strings.Contains(args, absent) {
			t.Errorf("opengrep was passed %s, which its CLI rejects: %s", absent, args)
		}
	}

	// Semgrep does have telemetry, and it stays off.
	sg, err := Semgrep().Invocation(
		scanner.Target{SourceRoot: t.TempDir(), Profile: model.ProfileStandard},
		scanner.Settings{RuleSource: rules},
		artefact(t), scanner.Workspace{Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("invocation: %v", err)
	}
	sgArgs := strings.Join(sg.Run.Args, " ")
	for _, required := range []string{"--metrics=off", "--disable-version-check", "--json"} {
		if !strings.Contains(sgArgs, required) {
			t.Errorf("the semgrep invocation omits %s: %s", required, sgArgs)
		}
	}
}

// An analyser error makes the result partial, so a half-scanned tree cannot
// claim the class.
func TestAnalyserErrorsMakeTheResultPartial(t *testing.T) {
	n := normalize(t, `{"results":[],"errors":[{"level":"error","message":"parse failure"}],
	  "paths":{"scanned":[]}}`)
	if !n.Partial {
		t.Fatal("an analyser error was reported as a complete scan")
	}
	if len(n.Covered) != 0 {
		t.Fatal("a partial static scan claimed coverage")
	}
}

func TestMalformedOutputIsAnError(t *testing.T) {
	if _, err := Opengrep().Normalize([]byte("{not json"), scanner.Workspace{Dir: t.TempDir()},
		scanner.Provenance{}, scanner.Settings{}); err == nil {
		t.Fatal("a malformed document was accepted as an empty result")
	}
}

func mentions(all []string, substr string) bool {
	for _, s := range all {
		if strings.Contains(s, substr) {
			return true
		}
	}
	return false
}

// The profiles grade risk to the target, and this engine sends the target
// nothing: it reads a local checkout and never opens a socket. Requiring
// verification made the safest engine unavailable at the safest profile.
func TestSourceAnalysisRunsAtTheLowestProfile(t *testing.T) {
	if got := (Engine{}).RequiredProfile(scanner.Settings{}); got != model.ProfileSafe {
		t.Errorf("required profile = %s, want discovery: this engine makes no request to the "+
			"target, so no profile above the lowest can be justified", got)
	}
	// And it must be permitted at every higher profile too.
	for _, p := range []model.Profile{
		model.ProfileSafe, model.ProfileStandard, model.ProfileAggressive,
	} {
		if !p.Permits(Engine{}.RequiredProfile(scanner.Settings{})) {
			t.Errorf("profile %s does not permit source analysis", p)
		}
	}
}

// M4 recorded that supporting opengrep alongside Semgrep "cost a name in a
// list", on the belief that the fork shares Semgrep's command line. Running the
// real opengrep v1.29.0 during the release gate showed otherwise, and the
// consequence was that the *preferred* engine could never run: every invocation
// exited 2 with "unknown option '--metrics'".
func TestOpengrepAndSemgrepGetDifferentArgumentVectors(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte("rules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	src := t.TempDir()
	w := scanner.Workspace{Dir: t.TempDir()}
	settings := scanner.Settings{RuleSource: dir}
	target := scanner.Target{SourceRoot: src, Profile: model.ProfileStandard}

	// Flags verified absent from the installed opengrep's own `scan --help`.
	absentFromOpengrep := []string{
		"--metrics=off", "--output", "--disable-version-check", "--quiet",
		"--timeout", "--max-target-bytes",
	}

	og, err := Opengrep().Invocation(target, settings, artefact(t), w)
	if err != nil {
		t.Fatal(err)
	}
	for _, flag := range absentFromOpengrep {
		for _, a := range og.Run.Args {
			if a == flag {
				t.Errorf("opengrep was passed %s, which its CLI does not accept", flag)
			}
		}
	}
	if !contains(og.Run.Args, "--json") || !contains(og.Run.Args, "--no-rewrite-rule-ids") {
		t.Errorf("opengrep lost a flag it needs: %v", og.Run.Args)
	}

	sg, err := Semgrep().Invocation(target, settings, artefact(t), w)
	if err != nil {
		t.Fatal(err)
	}
	// Semgrep keeps telemetry suppression, which is the whole reason the flag
	// existed: opengrep has no telemetry to suppress.
	if !contains(sg.Run.Args, "--metrics=off") {
		t.Errorf("semgrep lost --metrics=off: %v", sg.Run.Args)
	}
	if !contains(sg.Run.Args, "--no-rewrite-rule-ids") {
		t.Errorf("semgrep lost --no-rewrite-rule-ids: %v", sg.Run.Args)
	}
}

// A rule id that carries the operator's rules-directory path changes between
// runs whenever that directory is temporary or per-checkout, which breaks both
// finding deduplication and the reproducibility this project claims.
func TestRuleIdsAreNotRewrittenToIncludeLocalPaths(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "r.yaml"), []byte("rules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/usr/local/bin/opengrep", "/usr/local/bin/semgrep"} {
		inv, err := For(filepath.Base(path)).Invocation(
			scanner.Target{SourceRoot: t.TempDir(), Profile: model.ProfileStandard},
			scanner.Settings{RuleSource: dir},
			artefact(t), scanner.Workspace{Dir: t.TempDir()})
		if err != nil {
			t.Fatal(err)
		}
		if !contains(inv.Run.Args, "--no-rewrite-rule-ids") {
			t.Errorf("%s: rule ids would be rewritten to include the rules path: %v",
				filepath.Base(path), inv.Run.Args)
		}
	}
}

func contains(all []string, want string) bool {
	for _, a := range all {
		if a == want {
			return true
		}
	}
	return false
}

// artefact resolves an engine with a stand-in for opengrep's verified binary.
func artefact(t *testing.T) engines.Resolved {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "opengrep")
	if err := os.WriteFile(bin, []byte("binary"), 0o600); err != nil {
		t.Fatal(err)
	}
	return engines.Resolved{Artifact: bin}
}

// The container reads the checkout and rules read-only, with no network and a
// read-only root; opengrep's verified binary is mounted, never fetched.
func TestTheContainerOnlyReads(t *testing.T) {
	rules := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(rules, []byte("rules: []\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := artefact(t)
	inv, err := Opengrep().Invocation(scanner.Target{SourceRoot: t.TempDir()},
		scanner.Settings{RuleSource: rules}, r, scanner.Workspace{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if !inv.Run.ReadOnlyRoot {
		t.Error("the root filesystem is writable")
	}
	var sawBinary bool
	for _, m := range inv.Run.Mounts {
		if !m.ReadOnly {
			t.Errorf("%s is mounted writable", m.Target)
		}
		sawBinary = sawBinary || m.Source == r.Artifact
	}
	if !sawBinary || inv.Run.Entrypoint == "" {
		t.Errorf("opengrep's verified binary is not what runs: %+v", inv.Run)
	}
	if _, err := Opengrep().Invocation(scanner.Target{SourceRoot: t.TempDir()},
		scanner.Settings{RuleSource: rules}, engines.Resolved{}, scanner.Workspace{Dir: t.TempDir()}); err == nil {
		t.Error("opengrep was invoked without its verified binary")
	}
}

// Results name the file relative to the checkout, never the container's mount.
func TestLocationsAreRelativeToTheCheckout(t *testing.T) {
	n := normalize(t, `{"results":[{"check_id":"r","path":"/src/app.js","start":{"line":2},"end":{"line":2},
	  "extra":{"message":"m","severity":"ERROR"}}],"errors":[],"paths":{"scanned":["/src/app.js"]}}`)
	if got := n.Observations[0].Location; got != "app.js:2" {
		t.Errorf("location = %q", got)
	}
}
