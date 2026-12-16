package zap

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/goccy/go-yaml"

	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// A ZAP JSON report of the shape `zap.sh -cmd -quickout` writes.
const sample = `{"@version":"2.15.0","site":[{"@name":"http://127.0.0.1:8080",
 "alerts":[{"pluginid":"40018","alertRef":"40018-1","name":"SQL Injection",
   "riskcode":"3","confidence":"2","riskdesc":"High (Medium)",
   "desc":"SQL injection may be possible.","cweid":"89","wascid":"19",
   "instances":[{"uri":"http://127.0.0.1:8080/search?q=1","method":"GET","param":"q",
     "evidence":"syntax error"}]},
  {"pluginid":"10021","alertRef":"10021","name":"X-Content-Type-Options Missing",
   "riskcode":"1","confidence":"3","desc":"Header missing.","cweid":"693","wascid":"15",
   "instances":[{"uri":"http://127.0.0.1:8080/","method":"GET","param":"","evidence":""}]}]}]}`

func normalize(t *testing.T, body string, s scanner.Settings) scanner.Normalized {
	t.Helper()
	dir := t.TempDir()
	w := scanner.Workspace{Dir: dir}
	if err := os.WriteFile(filepath.Join(dir, reportFile), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	n, err := Engine{}.Normalize(nil, w, scanner.Provenance{Engine: "zap"}, s)
	if err != nil {
		t.Fatalf("normalize: %v", err)
	}
	return n
}

// ZAP's own risk and confidence scales must survive intact. Four risks and five
// confidences do not map onto Sulayi's scales, and converting would invent an
// assessment nobody made.
func TestNormalizePreservesZAPScalesVerbatim(t *testing.T) {
	n := normalize(t, sample, scanner.Settings{Extra: map[string]string{"mode": "active"}})
	if len(n.Observations) != 2 {
		t.Fatalf("observations = %d, want 2", len(n.Observations))
	}
	sqli := n.Observations[0]
	if sqli.RuleID != "40018-1" {
		t.Errorf("RuleID = %q, want the alertRef", sqli.RuleID)
	}
	if sqli.SourceSeverity != "High" {
		t.Errorf("SourceSeverity = %q, want ZAP's own label for riskcode 3", sqli.SourceSeverity)
	}
	if sqli.SourceConfidence != "Medium" {
		t.Errorf("SourceConfidence = %q, want ZAP's own label for confidence 2", sqli.SourceConfidence)
	}
	if sqli.Parameter != "q" {
		t.Errorf("Parameter = %q; the implicated input is what makes an alert actionable", sqli.Parameter)
	}
	refs := strings.Join(sqli.References, ",")
	if !strings.Contains(refs, "CWE-89") || !strings.Contains(refs, "WASC-19") {
		t.Errorf("references = %v", sqli.References)
	}
}

// The central §30 rule: a passive scan did not attempt injection, so it must not
// claim that class.
func TestPassiveModeClaimsNoActiveCoverage(t *testing.T) {
	passive := normalize(t, sample, scanner.Settings{})
	if len(passive.Covered) != 0 {
		t.Fatalf("a passive ZAP run claimed coverage %v; its passive rules observe responses and "+
			"do not send the payloads that would test injection", passive.Covered)
	}
	if !mentions(passive.Limitations, "were NOT assessed by it") {
		t.Errorf("the passive limitation is not stated: %v", passive.Limitations)
	}

	active := normalize(t, sample, scanner.Settings{Extra: map[string]string{"mode": "active"}})
	if len(active.Covered) == 0 {
		t.Error("an active ZAP run claimed no coverage at all")
	}
}

// Passive ZAP sends reads through the guard and is gated like Nuclei; the
// active scanner sends attack payloads and is gated at aggressive.
func TestProfileGating(t *testing.T) {
	for m, want := range map[string]model.Profile{
		"": model.ProfileStandard, "passive": model.ProfileStandard, "PASSIVE": model.ProfileStandard,
		"active": model.ProfileAggressive, "ACTIVE": model.ProfileAggressive,
	} {
		s := scanner.Settings{Extra: map[string]string{"mode": m}}
		if got := (Engine{}).RequiredProfile(s); got != want {
			t.Errorf("mode %q required profile = %s, want %s", m, got, want)
		}
	}
}

type plan struct {
	Jobs []struct {
		Type       string         `yaml:"type"`
		Parameters map[string]any `yaml:"parameters"`
	} `yaml:"jobs"`
}

func invoke(t *testing.T, target, m string) (scanner.Invocation, plan) {
	t.Helper()
	dir := t.TempDir()
	inv, err := (Engine{}).Invocation(scanner.Target{BaseURL: target},
		scanner.Settings{Extra: map[string]string{"mode": m}}, engines.Resolved{}, scanner.Workspace{Dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, planFile))
	if err != nil {
		t.Fatal(err)
	}
	var p plan
	if err := yaml.Unmarshal(raw, &p); err != nil {
		t.Fatalf("the plan is not YAML: %v\n%s", err, raw)
	}
	return inv, p
}

func jobTypes(p plan) []string {
	var out []string
	for _, j := range p.Jobs {
		out = append(out, j.Type)
	}
	return out
}

// The passive plan provably contains no active-scan job, and its spider
// neither submits nor posts forms; only active mode adds the active scanner.
func TestThePassivePlanHasNoActiveScan(t *testing.T) {
	_, passive := invoke(t, "http://127.0.0.1:3000", "passive")
	if got := strings.Join(jobTypes(passive), ","); got != "spider,passiveScan-wait,report" {
		t.Errorf("passive jobs = %s", got)
	}
	spider := passive.Jobs[0].Parameters
	if spider["processForm"] != false || spider["postForm"] != false {
		t.Errorf("the passive spider handles forms: %v", spider)
	}
	if _, active := invoke(t, "http://127.0.0.1:3000", "active"); strings.Join(jobTypes(active), ",") !=
		"spider,passiveScan-wait,activeScan,report" {
		t.Errorf("active jobs = %v", jobTypes(active))
	}
}

// ZAP is pointed at the gateway and at nothing else, and a hostile target URL
// stays a value in the plan.
func TestZAPGoesThroughTheGatewayAndTheTargetStaysData(t *testing.T) {
	inv, p := invoke(t, "http://127.0.0.1:3000/a\njobs:\n- type: activeScan", "passive")
	args := strings.Join(inv.Run.Args, " ")
	for _, want := range []string{"network.connection.httpProxy.enabled=true",
		"network.connection.httpProxy.host=127.0.0.1", "network.connection.httpProxy.port=8080",
		"-silent", "start.checkForUpdates=false"} {
		if !strings.Contains(args, want) {
			t.Errorf("ZAP is run without %q: %s", want, args)
		}
	}
	if got := strings.Join(jobTypes(p), ","); got != "spider,passiveScan-wait,report" {
		t.Errorf("a target URL changed the plan's jobs: %s", got)
	}
	if !inv.Run.ReadOnlyRoot || len(inv.Run.Mounts) != 1 || inv.Run.JoinNetworkOf != "" {
		t.Errorf("unexpected container shape: %+v", inv.Run)
	}
}

// A report that will not parse is a failure, not an empty result.
func TestMalformedReportIsAnError(t *testing.T) {
	dir := t.TempDir()
	w := scanner.Workspace{Dir: dir}
	if err := os.WriteFile(filepath.Join(dir, reportFile), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := (Engine{}).Normalize(nil, w, scanner.Provenance{}, scanner.Settings{}); err == nil {
		t.Fatal("a malformed ZAP report was accepted as an empty result")
	}
}

// A missing report with no stdout is a failure too.
func TestMissingReportIsAnError(t *testing.T) {
	w := scanner.Workspace{Dir: t.TempDir()}
	if _, err := (Engine{}).Normalize(nil, w, scanner.Provenance{}, scanner.Settings{}); err == nil {
		t.Fatal("a missing ZAP report was accepted as an empty result")
	}
}

// What ZAP did not reach must be stated.
func TestLimitationsAreStated(t *testing.T) {
	n := normalize(t, sample, scanner.Settings{})
	for _, want := range []string{"anonymous identity", "following links", PassiveOnlyLimitation} {
		if !mentions(n.Limitations, want) {
			t.Errorf("limitations do not mention %q: %v", want, n.Limitations)
		}
	}
}

// An alert with no instances still yields one observation rather than vanishing.
func TestAlertWithoutInstancesIsStillReported(t *testing.T) {
	n := normalize(t, `{"site":[{"@name":"http://x/","alerts":[
	  {"pluginid":"1","name":"Something","riskcode":"2","confidence":"1","instances":[]}]}]}`,
		scanner.Settings{})
	if len(n.Observations) != 1 {
		t.Fatalf("observations = %d, want 1", len(n.Observations))
	}
}

// Evidence is a fragment of a target response and is imported, but the caller
// sanitizes and redacts it. This asserts it is carried, not that it is trusted.
func TestEvidenceIsCarriedForTriage(t *testing.T) {
	n := normalize(t, sample, scanner.Settings{})
	if n.Observations[0].Evidence != "syntax error" {
		t.Errorf("evidence = %q; without it an alert cannot be triaged", n.Observations[0].Evidence)
	}
	whole, _ := json.Marshal(n.Observations)
	if strings.Contains(string(whole), "@version") {
		t.Error("report metadata leaked into observations")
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
