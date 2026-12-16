// M4 evaluation: external engines end to end.
//
// The bar is not "a scanner ran". It is that an external alert travels the whole
// pipeline as an observation and arrives in the report still labelled as one,
// and that an engine which failed makes the report *less* confident rather than
// quieter.
package evals

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engine"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/proc"
	"github.com/jaylordibe/sulayi/internal/report"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// behaviour is what the fake engine's container does when run.
type behaviour struct {
	stdout   string
	exitCode int
	// missing means the engine is not installed.
	missing bool
}

// fakeRuntime stands in for Docker or Podman: it returns what the engine's
// container is told to do.
type fakeRuntime struct{ b behaviour }

func (f fakeRuntime) Run(context.Context, container.RunSpec) (proc.Result, error) {
	r := proc.Result{Stdout: []byte(f.b.stdout), ExitCode: f.b.exitCode}
	if f.b.exitCode != 0 {
		return r, &proc.ExitError{Code: f.b.exitCode}
	}
	return r, nil
}

// jsonlEngine is a fake engine emitting one observation per line, like Nuclei.
type jsonlEngine struct {
	id   string
	caps []scanner.Capability
}

func (j jsonlEngine) ident() string {
	if j.id == "" {
		return "fakescan"
	}
	return j.id
}

func (j jsonlEngine) Meta() scanner.Meta {
	return scanner.Meta{
		ID: j.ident(), Title: "FakeScan", Capabilities: j.caps,
		Unlocks: "a weakness class Sulayi does not test natively",
	}
}

func (jsonlEngine) RequiredProfile(scanner.Settings) model.Profile { return model.ProfileStandard }

func (jsonlEngine) Prerequisite(scanner.Target, scanner.Settings) string { return "" }

func (j jsonlEngine) Invocation(
	t scanner.Target, _ scanner.Settings, _ engines.Resolved, _ scanner.Workspace,
) (scanner.Invocation, error) {
	return scanner.Invocation{
		Run:        container.RunSpec{Args: []string{"-target", t.BaseURL}},
		Provenance: scanner.Provenance{RuleSource: "fixture corpus at commit abc1234"},
	}, nil
}

func (j jsonlEngine) Normalize(
	stdout []byte, _ scanner.Workspace, _ scanner.Provenance, _ scanner.Settings,
) (scanner.Normalized, error) {
	var out scanner.Normalized
	for _, line := range strings.Split(strings.TrimSpace(string(stdout)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var o scanner.Observation
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			return scanner.Normalized{}, err
		}
		out.Observations = append(out.Observations, o)
	}
	out.Covered = j.caps
	return out, nil
}

const criticalAlert = `{"RuleID":"CVE-2021-44228","RuleName":"Log4Shell","Location":"http://127.0.0.1:1/api",` +
	`"SourceSeverity":"critical","SourceConfidence":"","References":["CWE-77","CVE-2021-44228"],` +
	`"Detail":"template matched"}`

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// engineOptions is an installed registry of the fake engines on a fake runtime.
func engineOptions(b behaviour) scanner.Options {
	var reg engines.Registry
	for _, id := range []string{"fakescan", "otherscan"} {
		reg.Engines = append(reg.Engines, engines.Engine{
			ID: id, Title: id, Image: "example.org/" + id, Network: engines.NetworkNone,
			Inputs:    []string{"target"},
			Resources: engines.Resources{Memory: "1g", CPUs: "1", PIDs: 64},
			Versions:  []engines.Version{{Version: "1.2.3", Digest: testDigest}},
		})
	}
	return scanner.Options{
		RunID: "eval-m4", Registry: reg,
		Runtime: func(context.Context) (scanner.Containers, error) { return fakeRuntime{b}, nil },
		Resolve: func(_ context.Context, id string) (engines.Resolved, error) {
			if b.missing {
				return engines.Resolved{}, errors.Join(engines.ErrNotInstalled, errors.New(id))
			}
			e, _ := reg.Engine(id)
			return engines.Resolved{Engine: e, Version: e.Versions[0], Ref: e.Ref(e.Versions[0])}, nil
		},
	}
}

func required() scanner.Settings {
	on := true
	return scanner.Settings{Enabled: &on, TimeoutSeconds: 30}
}

const sqlClass = scanner.Capability("CWE-89 SQL injection")

// runWithEngine assembles an assessment whose only work is the external engine.
func runWithEngine(t *testing.T, e scanner.Engine, s scanner.Settings, b behaviour) engine.Result {
	t.Helper()
	coll := scanner.RunAll(context.Background(), []scanner.Registered{{Engine: e, Settings: s}},
		scanner.Target{BaseURL: "http://127.0.0.1:1", Profile: model.ProfileStandard},
		engineOptions(b))

	res, err := engine.Run(context.Background(), engine.Options{
		RunID: "eval-m4", Target: "http://127.0.0.1:1", Profile: model.ProfileStandard,
		Surface:     engine.Surface{SpecDerived: true},
		Engines:     coll,
		Concurrency: 1, RequestsPerSecond: 100,
		Now: func() time.Time { return time.Unix(0, 0) },
	})
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	return res
}

func engineRow(t *testing.T, res engine.Result, id string) model.CoverageEntry {
	t.Helper()
	for _, e := range res.Coverage {
		if e.Dimension == scanner.DimensionEngine && e.Subject == id {
			return e
		}
	}
	t.Fatalf("no engine ledger row for %q; coverage: %+v", id, res.Coverage)
	return model.CoverageEntry{}
}

// ---------------------------------------------------------------------------
// The pipeline: alert -> observation -> evidence -> ledger -> JSON/SARIF
// ---------------------------------------------------------------------------

func TestM4_ExternalAlertTravelsThePipelineAsAnObservation(t *testing.T) {
	e := jsonlEngine{caps: []scanner.Capability{sqlClass}}
	res := runWithEngine(t, e, required(), behaviour{stdout: criticalAlert})

	if len(res.Findings) != 1 {
		t.Fatalf("findings = %d, want 1", len(res.Findings))
	}
	f := res.Findings[0]

	// The engine said critical. Sulayi says it has not judged it.
	if f.State != model.StateObserved {
		t.Errorf("state = %s, want observed", f.State)
	}
	if f.Severity != model.SeverityUnassessed {
		t.Errorf("severity = %s; the engine's 'critical' must not become a Sulayi severity",
			f.Severity)
	}
	if f.External == nil {
		t.Fatal("the finding carries no engine provenance")
	}
	for name, got := range map[string]string{
		"engine": f.External.Engine, "version": f.External.EngineVersion,
		"image": f.External.Image, "rule": f.External.RuleID,
		"source severity": f.External.Severity, "rule provenance": f.External.RuleProvenance,
	} {
		if got == "" {
			t.Errorf("provenance is missing %s", name)
		}
	}
	if f.External.Severity != "critical" {
		t.Errorf("the engine's severity was not preserved verbatim: %q", f.External.Severity)
	}

	// Ledger.
	row := engineRow(t, res, "fakescan")
	if row.Disposition != model.DispositionExecuted {
		t.Errorf("ledger row = %s/%s, want executed", row.Disposition, row.Cause)
	}

	// Reports.
	doc := report.Build(res, "test")
	if len(doc.Engines.Runs) != 1 || doc.Engines.Runs[0].Status != "completed" {
		t.Fatalf("the engine run is not reported: %+v", doc.Engines)
	}
	if !doc.Engines.Runs[0].Pinned || !strings.HasSuffix(doc.Engines.Runs[0].Image, "@"+testDigest) {
		t.Errorf("the run does not record the pinned image: %+v", doc.Engines.Runs[0])
	}
	if doc.Findings[0].External == nil || doc.Findings[0].External.Severity != "critical" {
		t.Error("engine provenance did not survive into the JSON report")
	}
	if !strings.Contains(doc.Engines.Statement, "recorded as observed") {
		t.Errorf("the engine statement does not say what a result means: %q", doc.Engines.Statement)
	}

	var sarif strings.Builder
	if err := report.WriteSARIF(&sarif, doc); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"fakescan", "CVE-2021-44228", "critical"} {
		if !strings.Contains(sarif.String(), want) {
			t.Errorf("SARIF lost engine provenance: missing %q", want)
		}
	}
}

// An engine's alert must never fail a build on its own.
func TestM4_ExternalObservationsCannotFailTheBuild(t *testing.T) {
	res := runWithEngine(t, jsonlEngine{}, required(), behaviour{stdout: criticalAlert})
	doc := report.Build(res, "test")

	if doc.Assurance.ConfirmedFindings != 0 {
		t.Errorf("an external alert was counted as confirmed")
	}
	if doc.Assurance.SuspectedFindings != 0 {
		t.Errorf("an external alert was counted as suspected")
	}
	for _, f := range res.Findings {
		if f.Severity.AtLeast(model.SeverityLow) {
			t.Errorf("an unverified external alert satisfies a policy threshold")
		}
	}
}

// ---------------------------------------------------------------------------
// Failure must make the report less confident, never quieter
// ---------------------------------------------------------------------------

func TestM4_EngineFailureDoesNotMakeTheReportCleaner(t *testing.T) {
	cases := map[string]behaviour{
		"not installed":    {missing: true},
		"crash":            {exitCode: 2},
		"malformed output": {stdout: "{not json"},
	}
	for name, b := range cases {
		t.Run(name, func(t *testing.T) {
			e := jsonlEngine{caps: []scanner.Capability{sqlClass}}
			res := runWithEngine(t, e, required(), b)

			row := engineRow(t, res, "fakescan")
			if row.Disposition != model.DispositionBlocked {
				t.Fatalf("ledger row = %s, want blocked", row.Disposition)
			}
			if !strings.Contains(row.Detail, "remain unassessed") {
				t.Errorf("the row lets a reader mistake failure for a clean result: %q", row.Detail)
			}
			if len(res.Findings) != 0 {
				t.Error("a failed engine contributed findings")
			}

			// The class it would have covered must still be listed as not
			// assessed. This is the whole point: a broken scanner must not
			// silently remove a limitation.
			var stillListed bool
			for _, c := range res.ClassesNotAssessed {
				if strings.HasPrefix(c, string(sqlClass)) {
					stillListed = true
					if strings.Contains(c, "assessed by") {
						t.Errorf("a failed engine qualified a class as assessed: %q", c)
					}
				}
			}
			if !stillListed {
				t.Errorf("a failed engine removed a class from classesNotAssessed: %v",
					res.ClassesNotAssessed)
			}

			// And it is a recorded tool failure, not just a quiet row.
			if len(res.ToolFailures) == 0 {
				t.Error("an engine failure was not recorded as a tool failure")
			}
			doc := report.Build(res, "test")
			if len(doc.Engines.Failures) == 0 {
				t.Error("the report does not name the failed engine")
			}
		})
	}
}

// A successful engine removes its class from the not-assessed list, but only
// with its provenance attached: "assessed by Nuclei against these templates" and
// "assessed" are different claims.
func TestM4_SuccessfulEngineQualifiesRatherThanErasesCoverage(t *testing.T) {
	e := jsonlEngine{caps: []scanner.Capability{sqlClass}}
	res := runWithEngine(t, e, required(), behaviour{stdout: criticalAlert})

	var found bool
	for _, c := range res.ClassesNotAssessed {
		if strings.HasPrefix(c, string(sqlClass)) {
			found = true
			if !strings.Contains(c, "assessed by fakescan 1.2.3") {
				t.Errorf("the class was not qualified with the engine and version: %q", c)
			}
			if !strings.Contains(c, "not verified by Sulayi") {
				t.Errorf("the qualification does not say the results are unverified: %q", c)
			}
			if !strings.Contains(c, "fixture corpus at commit abc1234") {
				t.Errorf("the qualification does not name the corpus that ran: %q", c)
			}
		}
	}
	if !found {
		t.Errorf("the covered class vanished from the account entirely: %v", res.ClassesNotAssessed)
	}
}

// Two engines reporting the same thing is not verification.
func TestM4_AgreementBetweenEnginesIsNotConfirmation(t *testing.T) {
	coll := scanner.RunAll(context.Background(), []scanner.Registered{
		{Engine: jsonlEngine{}, Settings: required()},
		{Engine: jsonlEngine{id: "otherscan"}, Settings: required()},
	}, scanner.Target{BaseURL: "http://127.0.0.1:1", Profile: model.ProfileStandard},
		engineOptions(behaviour{stdout: criticalAlert}))

	if len(coll.Findings) != 2 {
		t.Fatalf("findings = %d, want one per engine", len(coll.Findings))
	}
	for _, f := range coll.Findings {
		if f.State != model.StateObserved {
			t.Errorf("agreement between engines promoted a finding to %s", f.State)
		}
	}
}

// A run with no engines configured says so rather than staying silent.
func TestM4_NoEnginesConfiguredIsStated(t *testing.T) {
	off := false
	res := runWithEngine(t, jsonlEngine{}, scanner.Settings{Enabled: &off}, behaviour{})
	doc := report.Build(res, "test")
	if !strings.Contains(doc.Engines.Statement, "0 external engine(s) completed") ||
		!strings.Contains(doc.Engines.Statement, "1 were not selected") {
		t.Errorf("statement = %q", doc.Engines.Statement)
	}
	// A skipped engine adds no ledger row: the ledger accounts for planned work.
	for _, e := range res.Coverage {
		if e.Dimension == scanner.DimensionEngine {
			t.Errorf("a disabled engine produced a ledger row: %+v", e)
		}
	}
}

// Each class names only the engines that assessed it.
func TestM4_EachClassNamesOnlyItsOwnEngine(t *testing.T) {
	other := scanner.Capability("CWE-798 Use of hard-coded credentials")
	coll := scanner.RunAll(context.Background(), []scanner.Registered{
		{Engine: jsonlEngine{caps: []scanner.Capability{sqlClass}}, Settings: required()},
		{Engine: jsonlEngine{id: "otherscan", caps: []scanner.Capability{other}}, Settings: required()},
	}, scanner.Target{BaseURL: "http://127.0.0.1:1", Profile: model.ProfileStandard},
		engineOptions(behaviour{stdout: criticalAlert}))
	res, err := engine.Run(context.Background(), engine.Options{
		RunID: "eval-m4", Target: "http://127.0.0.1:1", Profile: model.ProfileStandard,
		Surface: engine.Surface{SpecDerived: true}, Engines: coll,
		Concurrency: 1, RequestsPerSecond: 100, Now: func() time.Time { return time.Unix(0, 0) },
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.ClassesNotAssessed {
		if strings.HasPrefix(c, string(sqlClass)) && strings.Contains(c, "otherscan") {
			t.Errorf("SQL injection is credited to an engine that did not cover it: %q", c)
		}
	}
}
