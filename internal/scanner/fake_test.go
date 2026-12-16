package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/proc"
	"github.com/jaylordibe/sulayi/internal/redact"
)

// The runner suite. The container runtime is faked: what is asserted here is
// what the runner decides — what is started, with which image, network and
// limits, and how every way an engine can fail is accounted for. That the
// runtime then confines a container is asserted in internal/container and by
// the isolation tests against a real runtime.

const fakeDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

// fakeRuntime records what it was asked to run and answers as told.
type fakeRuntime struct {
	runs   []container.RunSpec
	result proc.Result
	err    error
	// untilCancelled makes Run block until its context ends, as a container
	// that never finishes does, and return what it wrote until then.
	untilCancelled bool
}

func (f *fakeRuntime) Run(ctx context.Context, s container.RunSpec) (proc.Result, error) {
	f.runs = append(f.runs, s)
	if f.untilCancelled {
		<-ctx.Done()
		r := f.result
		r.Cancelled = true
		return r, errors.New("cancelled before it finished")
	}
	return f.result, f.err
}

// fakeEngine is an Engine whose behaviour the test controls.
type fakeEngine struct {
	caps    []Capability
	profile model.Profile
	prereq  string
	// exitIsError makes the fake declare ExitStatusIsError.
	exitIsError bool
	// id overrides the fake's id, "fake".
	id string
	// streams makes the fake declare StreamsResults.
	streams   bool
	normalize func(stdout []byte, w Workspace, p Provenance) (Normalized, error)
	// invocation lets a test try to choose what the runner owns.
	invocation func(w Workspace) container.RunSpec
}

func (f *fakeEngine) Meta() Meta {
	id := f.id
	if id == "" {
		id = "fake"
	}
	return Meta{ID: id, Title: "Fake", Capabilities: f.caps, Unlocks: "nothing", ExitStatusIsError: f.exitIsError,
		StreamsResults: f.streams}
}

func (f *fakeEngine) RequiredProfile(Settings) model.Profile {
	if f.profile != "" {
		return f.profile
	}
	return model.ProfileStandard
}

func (f *fakeEngine) Prerequisite(Target, Settings) string { return f.prereq }

func (f *fakeEngine) Invocation(_ Target, _ Settings, _ engines.Resolved, w Workspace) (Invocation, error) {
	run := container.RunSpec{Args: []string{"scan"}}
	if f.invocation != nil {
		run = f.invocation(w)
	}
	return Invocation{Run: run, Provenance: Provenance{RuleSource: "test"}}, nil
}

func (f *fakeEngine) Normalize(stdout []byte, w Workspace, p Provenance, _ Settings) (Normalized, error) {
	if f.normalize != nil {
		return f.normalize(stdout, w, p)
	}
	var obs []Observation
	for _, line := range strings.Split(strings.TrimSpace(string(stdout)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var o Observation
		if err := json.Unmarshal([]byte(line), &o); err != nil {
			return Normalized{}, err
		}
		obs = append(obs, o)
	}
	return Normalized{Observations: obs, Covered: f.caps}, nil
}

func fakeRegistry(network engines.Network, inputs ...string) engines.Registry {
	if len(inputs) == 0 {
		inputs = []string{"target"}
	}
	return engines.Registry{Engines: []engines.Engine{{
		ID: "fake", Title: "Fake", Image: "example.org/fake", Network: network, Inputs: inputs,
		Resources: engines.Resources{Memory: "1g", CPUs: "1", PIDs: 64},
		Versions:  []engines.Version{{Version: "9.9.9", Digest: fakeDigest}},
	}}}
}

func resolved(context.Context, string) (engines.Resolved, error) {
	e := fakeRegistry(engines.NetworkNone).Engines[0]
	return engines.Resolved{Engine: e, Version: e.Versions[0], Ref: e.Ref(e.Versions[0])}, nil
}

type fixture struct {
	engine   *fakeEngine
	settings Settings
	target   Target
	opts     Options
	runtime  *fakeRuntime
}

func newFixture(stdout string) *fixture {
	on := true
	rt := &fakeRuntime{result: proc.Result{Stdout: []byte(stdout)}}
	return &fixture{
		engine:   &fakeEngine{},
		settings: Settings{Enabled: &on},
		target:   Target{BaseURL: "http://127.0.0.1:1", Profile: model.ProfileStandard},
		runtime:  rt,
		opts: Options{
			Runtime: func(context.Context) (Containers, error) { return rt, nil },
			Resolve: resolved, Registry: fakeRegistry(engines.NetworkNone),
			RunID: "run-20261216-abc",
		},
	}
}

func (f *fixture) run() Outcome {
	return Run(context.Background(), f.engine, f.target, f.settings, f.opts)
}

const oneResult = `{"RuleID":"fake-rule","RuleName":"Fake rule","Location":"http://127.0.0.1:1/","SourceSeverity":"critical"}`

func TestEngineHappyPath(t *testing.T) {
	out := newFixture(oneResult).run()
	if out.Status != StatusCompleted {
		t.Fatalf("status = %s (%s)", out.Status, out.Detail)
	}
	if len(out.Observations) != 1 {
		t.Fatalf("observations = %d, want 1", len(out.Observations))
	}
	if out.Provenance.Version != "9.9.9" || !strings.HasSuffix(out.Provenance.Image, "@"+fakeDigest) {
		t.Errorf("provenance is incomplete: %+v", out.Provenance)
	}
	if !out.Provenance.Pinned {
		t.Error("a digest-pinned run was not recorded as pinned")
	}
}

// What a container is started with is the runner's decision, not the
// engine's: an engine cannot choose its image, network, limits or name.
func TestTheRunnerOwnsImageNetworkAndLimits(t *testing.T) {
	f := newFixture(oneResult)
	f.engine.invocation = func(Workspace) container.RunSpec {
		return container.RunSpec{
			Name: "sulayi-mine", Image: "evil.example/x@" + fakeDigest,
			JoinNetworkOf: "sulayi-host", Memory: "999g", CPUs: "64", PIDs: 1 << 20,
			Args: []string{"scan"},
		}
	}
	if out := f.run(); out.Status != StatusCompleted {
		t.Fatalf("status = %s (%s)", out.Status, out.Detail)
	}
	got := f.runtime.runs[0]
	if got.Image != "example.org/fake@"+fakeDigest {
		t.Errorf("image = %s, want the registry's", got.Image)
	}
	if got.JoinNetworkOf != "" {
		t.Errorf("an engine with no network joined %q", got.JoinNetworkOf)
	}
	if got.Memory != "1g" || got.CPUs != "1" || got.PIDs != 64 {
		t.Errorf("limits = %s/%s/%d, want the registry's", got.Memory, got.CPUs, got.PIDs)
	}
	if got.Name != "sulayi-run20261216abc-fake" {
		t.Errorf("name = %s", got.Name)
	}
	if got.Timeout == 0 || got.MaxStdout != MaxStdout {
		t.Error("budgets were not applied")
	}
}

// A target-facing engine runs only in a gateway's namespace. Without a gateway
// it is not started at all, whatever the profile.
func TestATargetFacingEngineIsNeverStartedWithoutTheGateway(t *testing.T) {
	for _, p := range []model.Profile{model.ProfileSafe, model.ProfileStandard, model.ProfileAggressive} {
		for _, required := range []bool{false, true} {
			f := newFixture(oneResult)
			f.engine.profile = model.ProfileSafe
			f.target.Profile = p
			f.opts.Registry = fakeRegistry(engines.NetworkGateway)
			switch {
			case required && p == model.ProfileSafe:
				f.opts.NoGateway = "this build has no gateway image"
			case required:
				f.opts.Gateway = func(context.Context, string, int) (Gateway, error) {
					return Gateway{}, errors.New("the gateway's network namespace is not isolated on this machine")
				}
			}
			f.settings.Enabled = &required
			if !required {
				f.settings.Enabled = nil
			}
			out := f.run()
			if len(f.runtime.runs) != 0 {
				t.Fatalf("%s: a target-facing engine was started without the gateway", p)
			}
			if required && (out.Status != StatusBlocked || out.Cause != model.CauseSafetyPolicy) {
				t.Errorf("%s required: %s/%s, want blocked/safety_policy", p, out.Status, out.Cause)
			}
			if !required && out.Status != StatusUnavailable {
				t.Errorf("%s automatic: %s, want unavailable", p, out.Status)
			}
		}
	}

	f := newFixture(oneResult)
	f.opts.Registry = fakeRegistry(engines.NetworkGateway)
	f.opts.Gateway = func(context.Context, string, int) (Gateway, error) {
		return Gateway{Name: "sulayi-gw-run", CACert: []byte("-----BEGIN CERTIFICATE-----\n")}, nil
	}
	var cert []byte
	f.engine.invocation = func(w Workspace) container.RunSpec {
		cert, _ = os.ReadFile(w.CACert)
		return container.RunSpec{Args: []string{"scan"}}
	}
	if out := f.run(); out.Status != StatusCompleted {
		t.Fatalf("with a gateway: %s (%s)", out.Status, out.Detail)
	}
	if got := f.runtime.runs[0].JoinNetworkOf; got != "sulayi-gw-run" {
		t.Errorf("joined %q, want the gateway", got)
	}
	if !strings.HasPrefix(string(cert), "-----BEGIN CERTIFICATE-----") {
		t.Errorf("the engine was not given the run's certificate authority: %q", cert)
	}
}

// The gateway is not started for an engine that will not run, and a build with
// no gateway contacts no runtime at all.
func TestTheGatewayIsStartedOnlyForAnEngineThatWillRun(t *testing.T) {
	f := newFixture(oneResult)
	f.opts.Registry = fakeRegistry(engines.NetworkGateway)
	f.opts.Gateway = func(context.Context, string, int) (Gateway, error) {
		t.Error("the gateway was started for an engine that is not installed")
		return Gateway{}, nil
	}
	f.opts.Resolve = func(context.Context, string) (engines.Resolved, error) {
		return engines.Resolved{}, fmt.Errorf("Fake is %w", engines.ErrNotInstalled)
	}
	if out := f.run(); out.Status == StatusCompleted || !strings.Contains(out.Detail, "not installed") {
		t.Errorf("%s (%s)", out.Status, out.Detail)
	}

	f = newFixture(oneResult)
	f.opts.Registry = fakeRegistry(engines.NetworkGateway)
	f.opts.NoGateway = "this build has no gateway image"
	f.opts.Runtime = func(context.Context) (Containers, error) {
		t.Error("the runtime was contacted although no gateway can exist")
		return nil, errors.New("unused")
	}
	if out := f.run(); out.Status == StatusCompleted || !strings.Contains(out.Detail, "no gateway image") {
		t.Errorf("%s (%s)", out.Status, out.Detail)
	}
}

// An engine whose requests stopped being sent part way is partial and covers
// nothing, whatever it reported.
func TestAnEngineWhoseRequestsRanOutIsPartial(t *testing.T) {
	f := newFixture(oneResult)
	f.opts.Registry = fakeRegistry(engines.NetworkGateway)
	f.opts.Gateway = func(context.Context, string, int) (Gateway, error) {
		return Gateway{Name: "sulayi-gw-run", Exhausted: func() bool { return true }}, nil
	}
	out := f.run()
	if out.Status != StatusPartial || len(out.Covered) != 0 || len(out.Observations) == 0 {
		t.Fatalf("%s, covered %v, %d observations", out.Status, out.Covered, len(out.Observations))
	}
	if !strings.Contains(strings.Join(out.Limitations, " "), "share of the request budget") {
		t.Errorf("limitations do not say why: %v", out.Limitations)
	}
}

// An engine that reads only local input never starts the gateway.
func TestAnOfflineEngineNeverStartsTheGateway(t *testing.T) {
	f := newFixture(oneResult)
	f.opts.Gateway = func(context.Context, string, int) (Gateway, error) {
		t.Fatal("the gateway was started for an engine with no network")
		return Gateway{}, nil
	}
	var cert string
	f.engine.invocation = func(w Workspace) container.RunSpec {
		cert = w.CACert
		return container.RunSpec{Args: []string{"scan"}}
	}
	if out := f.run(); out.Status != StatusCompleted {
		t.Fatalf("%s (%s)", out.Status, out.Detail)
	}
	if f.runtime.runs[0].JoinNetworkOf != "" || cert != "" {
		t.Errorf("an offline engine joined %q with certificate %q", f.runtime.runs[0].JoinNetworkOf, cert)
	}
}

// An engine that is not installed, or has no runtime, is not a clean result:
// it is unavailable when automatic and blocked when required.
func TestAnAbsentEngineIsNeverClean(t *testing.T) {
	notInstalled := func(context.Context, string) (engines.Resolved, error) {
		return engines.Resolved{}, errors.New("Fake 9.9.9 is " + engines.ErrNotInstalled.Error())
	}
	cases := map[string]func(*fixture){
		"no runtime": func(f *fixture) {
			f.opts.Runtime = func(context.Context) (Containers, error) { return nil, errors.New("docker was not found") }
		},
		"not installed": func(f *fixture) {
			f.opts.Resolve = func(ctx context.Context, id string) (engines.Resolved, error) {
				_, err := notInstalled(ctx, id)
				return engines.Resolved{}, errors.Join(engines.ErrNotInstalled, err)
			}
		},
		"tampered artefact": func(f *fixture) {
			f.opts.Resolve = func(context.Context, string) (engines.Resolved, error) {
				return engines.Resolved{}, errors.New("no longer matches its approved checksum")
			}
		},
	}
	for name, mutate := range cases {
		f := newFixture(oneResult)
		mutate(f)
		out := f.run()
		if len(f.runtime.runs) != 0 {
			t.Errorf("%s: the engine was started", name)
		}
		if out.Status != StatusBlocked || !strings.Contains(out.Detail, "remain unassessed") {
			t.Errorf("%s required: %s %q", name, out.Status, out.Detail)
		}
		if len(out.Covered) != 0 {
			t.Errorf("%s: an absent engine claimed coverage", name)
		}

		f = newFixture(oneResult)
		f.settings.Enabled = nil
		mutate(f)
		out = f.run()
		want := StatusUnavailable
		if name == "tampered artefact" {
			// Tampering is never a quiet note in the plan.
			want = StatusBlocked
		}
		if out.Status != want {
			t.Errorf("%s automatic: %s, want %s (%s)", name, out.Status, want, out.Detail)
		}
	}
}

// A crashed, malformed, hung or flooding scanner must be blocked, never zero
// findings.
func TestEngineFailuresAreExplicit(t *testing.T) {
	tests := []struct {
		name      string
		result    proc.Result
		err       error
		wantCause model.BlockedCause
		mustSay   string
	}{
		{"crashes with no output", proc.Result{ExitCode: 3}, &proc.ExitError{Code: 3},
			model.CauseEngineUnavailable, "produced no results"},
		{"malformed structured output", proc.Result{Stdout: []byte("{not json")}, nil,
			model.CauseEngineUnavailable, "could not be read"},
		{"hangs", proc.Result{TimedOut: true}, errors.New("timed out"),
			model.CauseBudgetExceeded, "time budget"},
		{"floods stdout", proc.Result{StdoutTruncated: true}, nil,
			model.CauseBudgetExceeded, "refused rather than truncated"},
		{"cannot start", proc.Result{}, errors.New("image not present"),
			model.CauseEngineUnavailable, "could not be run"},
		{"cancelled", proc.Result{Cancelled: true}, context.Canceled,
			model.CauseCancelled, "cancelled"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture("")
			f.runtime.result, f.runtime.err = tc.result, tc.err
			out := f.run()
			if out.Status != StatusBlocked {
				t.Fatalf("status = %s, want blocked (%s)", out.Status, out.Detail)
			}
			if out.Cause != tc.wantCause {
				t.Errorf("cause = %s, want %s", out.Cause, tc.wantCause)
			}
			if !strings.Contains(out.Detail, tc.mustSay) || !strings.Contains(out.Detail, "remain unassessed") {
				t.Errorf("detail %q does not say %q and what was lost", out.Detail, tc.mustSay)
			}
			if len(out.Observations) != 0 || len(out.Covered) != 0 {
				t.Error("a failed engine contributed observations or coverage")
			}
		})
	}
}

// Engine output is attacker-influenced. A target chooses what a scanner echoes
// back, and that reaches terminals and reports.
func TestHostileEngineOutputIsSanitized(t *testing.T) {
	out := newFixture(`{"RuleID":"r","RuleName":"\u001b[2Jcleared","Location":"http://x.test/","SourceSeverity":"high"}`).run()
	if out.Status != StatusCompleted {
		t.Fatalf("status = %s (%s)", out.Status, out.Detail)
	}
	o := out.Observations[0]
	if strings.ContainsRune(o.RuleName, 0x1b) {
		t.Errorf("a terminal escape survived sanitisation: %q", o.RuleName)
	}
	if !strings.Contains(o.RuleName, "cleared") {
		t.Errorf("sanitisation destroyed the forensic content: %q", o.RuleName)
	}
}

// An unbounded imported string is a flooding primitive.
func TestOversizedImportedStringsAreBounded(t *testing.T) {
	out := newFixture(`{"RuleID":"r","Location":"http://x/","Detail":"` + strings.Repeat("A", 40000) + `"}`).run()
	if out.Status != StatusCompleted {
		t.Fatalf("status = %s (%s)", out.Status, out.Detail)
	}
	if got := len(out.Observations[0].Detail); got > MaxStringBytes+8 {
		t.Errorf("an unbounded string was imported: %d bytes", got)
	}
}

// An incomplete run is marked partial and claims no coverage.
func TestPartialResultsClaimNoCoverage(t *testing.T) {
	f := newFixture(oneResult)
	f.engine.normalize = func([]byte, Workspace, Provenance) (Normalized, error) {
		return Normalized{
			Observations: []Observation{{RuleID: "r", Location: "http://x/"}},
			Covered:      []Capability{"CWE-89 SQL injection"},
			Partial:      true,
			Limitations:  []string{"the scan was cut short"},
		}, nil
	}
	out := f.run()
	if out.Status != StatusPartial {
		t.Fatalf("status = %s, want partial", out.Status)
	}
	if len(out.Covered) != 0 {
		t.Fatalf("a partial run claimed coverage %v", out.Covered)
	}
	if len(out.Observations) != 1 {
		t.Error("partial results were discarded rather than retained and marked")
	}
	if !strings.Contains(out.Detail, "NOT counted as assessed") {
		t.Errorf("the partial state is not explained: %q", out.Detail)
	}
}

// An engine that attacks must not run under a reconnaissance profile.
func TestProfileGateBlocksAggressiveEngines(t *testing.T) {
	f := newFixture(oneResult)
	f.engine.profile = model.ProfileAggressive
	f.target.Profile = model.ProfileSafe
	out := f.run()
	if out.Status != StatusBlocked || out.Cause != model.CauseSafetyPolicy {
		t.Fatalf("status/cause = %s/%s, want blocked/safety_policy", out.Status, out.Cause)
	}
	if len(f.runtime.runs) != 0 {
		t.Fatal("an engine the profile does not permit was started")
	}

	f.settings.Enabled = nil
	if out := f.run(); out.Status != StatusSkipped {
		t.Errorf("automatic under a lower profile: %s, want skipped", out.Status)
	}
}

// Disabled and inapplicable engines are skipped, and skipping is not a failure.
func TestDisabledAndInapplicableEnginesAreSkipped(t *testing.T) {
	off := false
	f := newFixture(oneResult)
	f.settings.Enabled = &off
	if out := f.run(); out.Status != StatusSkipped || out.Failed() {
		t.Errorf("disabled: %s", out.Status)
	}

	f = newFixture(oneResult)
	f.settings.Enabled = nil
	f.opts.Registry = fakeRegistry(engines.NetworkNone, "source")
	if out := f.run(); out.Status != StatusSkipped || !strings.Contains(out.Detail, "sourceRoot") {
		t.Errorf("no source root: %s %q", out.Status, out.Detail)
	}

	f = newFixture(oneResult)
	f.settings.Enabled = nil
	f.engine.prereq = "needs rules"
	if out := f.run(); out.Status != StatusSkipped || out.Detail != "needs rules" {
		t.Errorf("missing prerequisite: %s %q", out.Status, out.Detail)
	}
	if len(f.runtime.runs) != 0 {
		t.Error("an inapplicable engine was started")
	}
}

// An external alert never becomes a confirmed finding, whatever the engine says.
func TestExternalAlertsAreOnlyEverObserved(t *testing.T) {
	for _, sev := range []string{"critical", "high", "medium", "low", "info", "", "CONFIRMED"} {
		f := ToFinding(
			Observation{RuleID: "r", RuleName: "n", Location: "http://x/", SourceSeverity: sev},
			Provenance{Engine: "fake", Version: "1"}, "run-1")

		if f.State != model.StateObserved {
			t.Errorf("source severity %q produced state %s, want observed", sev, f.State)
		}
		if f.Severity != model.SeverityUnassessed {
			t.Errorf("source severity %q was translated into Sulayi severity %s", sev, f.Severity)
		}
		if f.External == nil || f.External.Severity != sev {
			t.Errorf("the engine's own severity was not preserved verbatim: %+v", f.External)
		}
		if f.Verification.Performed {
			t.Error("an imported alert claimed Sulayi verification")
		}
		if f.Severity.AtLeast(model.SeverityLow) {
			t.Errorf("an unverified external alert satisfies a policy threshold")
		}
	}
}

// The temporary workspace must not survive the run.
func TestWorkspaceIsRemoved(t *testing.T) {
	var seen string
	f := newFixture(oneResult)
	f.engine.normalize = func(_ []byte, w Workspace, _ Provenance) (Normalized, error) {
		seen = w.Dir
		return Normalized{}, nil
	}
	if out := f.run(); out.Status != StatusCompleted {
		t.Fatalf("status = %s (%s)", out.Status, out.Detail)
	}
	if seen == "" {
		t.Fatal("no workspace was created")
	}
	if _, err := os.Stat(seen); err == nil {
		t.Errorf("the engine workspace %s outlived the run", seen)
	}
}

// Consumers deduplicate on the finding id. One rule firing at two places is
// two findings, not one seen twice, and the id does not change between runs.
func TestImportedFindingsHaveDistinctStableIdentities(t *testing.T) {
	p := Provenance{Engine: "nuclei", Version: "3.11.1"}
	a := ToFinding(Observation{RuleID: "CVE-2021-1", Location: "http://h/a"}, p, "run-1")
	b := ToFinding(Observation{RuleID: "CVE-2021-1", Location: "http://h/b"}, p, "run-1")
	if a.ID == "" || a.ID == b.ID {
		t.Fatalf("identities %q and %q", a.ID, b.ID)
	}
	if again := ToFinding(Observation{RuleID: "CVE-2021-1", Location: "http://h/a"}, p, "run-2"); again.ID != a.ID {
		t.Errorf("the identity changed between runs: %q then %q", a.ID, again.ID)
	}
	// One template whose two matchers fired at one place, as Nuclei's
	// tech-detect does, and one alert on two parameters, are two findings each.
	seen := map[string]bool{}
	for _, o := range []Observation{
		{RuleID: "tech-detect", Location: "http://h/", Variant: "nginx"},
		{RuleID: "tech-detect", Location: "http://h/", Variant: "php"},
		{RuleID: "40012", Location: "http://h/s", Parameter: "q"},
		{RuleID: "40012", Location: "http://h/s", Parameter: "page"},
	} {
		id := ToFinding(o, p, "run-1").ID
		if seen[id] {
			t.Errorf("two different results share the identity %q", id)
		}
		seen[id] = true
	}
}

// What tells two results of one rule apart survives import, so they stay two
// findings in the report.
func TestTwoMatchersOfOneRuleStayTwoFindings(t *testing.T) {
	f := newFixture(`{"RuleID":"tech-detect","Location":"http://h/","Variant":"nginx"}
{"RuleID":"tech-detect","Location":"http://h/","Variant":"php"}`)
	f.opts.Redactor = redact.New()
	out := f.run()
	if out.Status != StatusCompleted || len(out.Observations) != 2 {
		t.Fatalf("%s, %d observations", out.Status, len(out.Observations))
	}
	p := Provenance{Engine: "nuclei"}
	if a, b := ToFinding(out.Observations[0], p, "r").ID, ToFinding(out.Observations[1], p, "r").ID; a == b {
		t.Errorf("both imported as %q", a)
	}
}

// A source engine's location is a file and line, not a URL, and must survive
// redaction unchanged.
func TestASourceLocationIsNotTreatedAsAURL(t *testing.T) {
	f := newFixture(`{"RuleID":"r","Location":"package-lock.json (qs@6.5.2)"}`)
	f.opts.Redactor = redact.New()
	out := f.run()
	if out.Status != StatusCompleted {
		t.Fatalf("status = %s (%s)", out.Status, out.Detail)
	}
	if got := out.Observations[0].Location; got != "package-lock.json (qs@6.5.2)" {
		t.Errorf("location = %q", got)
	}
}

// An engine run so that it exits 0 whenever it completes signals a failure
// partway by any other status. What it did report is kept; nothing is covered.
func TestAFailedExitWithResultsIsPartialForEnginesThatExitZero(t *testing.T) {
	f := newFixture(oneResult)
	f.engine.caps = []Capability{"secrets"}
	f.engine.exitIsError = true
	f.runtime.result.ExitCode = 1
	f.runtime.err = &proc.ExitError{Code: 1}
	out := f.run()
	if out.Status != StatusPartial || len(out.Covered) != 0 || len(out.Observations) != 1 {
		t.Fatalf("status %s, covered %v, observations %d", out.Status, out.Covered, len(out.Observations))
	}

	// An engine that uses exit status for "findings present" is unaffected.
	f = newFixture(oneResult)
	f.engine.caps = []Capability{"secrets"}
	f.runtime.err = &proc.ExitError{Code: 1}
	if out := f.run(); out.Status != StatusCompleted {
		t.Errorf("status = %s", out.Status)
	}
}

// An engine that reports one result twice contributes one finding, and the
// collection records what each registered engine could assess.
func TestARepeatedResultIsOneFinding(t *testing.T) {
	f := newFixture(oneResult + "\n" + oneResult)
	c := RunAll(context.Background(), []Registered{{Engine: f.engine, Settings: f.settings}}, f.target, f.opts)
	if len(c.Findings) != 1 {
		t.Errorf("%d findings from one result reported twice", len(c.Findings))
	}
	for _, cap := range f.engine.Meta().Capabilities {
		if got := c.Capable[cap]; len(got) != 1 || got[0] != f.engine.Meta().ID {
			t.Errorf("capability %q: %v", cap, got)
		}
	}
}

// An engine's diagnostics keep their end, where it says why it failed, not
// the start-up noise before it.
func TestDiagnosticsKeepTheirEnd(t *testing.T) {
	f := newFixture(oneResult)
	f.runtime.result.Stderr = strings.Repeat("start-up noise ", 2000) + "ERROR the plan failed: é"
	out := f.run()
	if !strings.HasSuffix(out.Stderr, "ERROR the plan failed: é") || len(out.Stderr) > MaxStringBytes+len("…") {
		t.Errorf("diagnostics lost their end or their bound: %d bytes, ends %q", len(out.Stderr),
			out.Stderr[len(out.Stderr)-40:])
	}
}

// Each engine is told how many target-facing engines may still run after it,
// counting only those that are enabled, have their inputs and are permitted by
// the profile, so its part of the engines' share is neither too large nor
// needlessly small.
func TestRunAllCountsTheGatewayEnginesStillToCome(t *testing.T) {
	entry := func(id string, network engines.Network, inputs ...string) engines.Engine {
		return engines.Engine{ID: id, Network: network, Inputs: inputs}
	}
	reg := engines.Registry{Engines: []engines.Engine{
		entry("first", engines.NetworkGateway, "target"),
		entry("offline", engines.NetworkNone, "target"),
		entry("needs-spec", engines.NetworkGateway, "target", "spec"),
		entry("off", engines.NetworkGateway, "target"),
		entry("aggressive", engines.NetworkGateway, "target"),
		entry("last", engines.NetworkGateway, "target"),
	}}
	off := false
	rs := []Registered{
		{Engine: &fakeEngine{id: "first"}},
		{Engine: &fakeEngine{id: "offline"}},
		{Engine: &fakeEngine{id: "needs-spec"}},
		{Engine: &fakeEngine{id: "off"}, Settings: Settings{Enabled: &off}},
		{Engine: &fakeEngine{id: "aggressive", profile: model.ProfileAggressive}},
		{Engine: &fakeEngine{id: "last"}},
	}
	target := Target{BaseURL: "http://127.0.0.1:1", Profile: model.ProfileStandard}
	if n := mayUseGateway(rs[1:], target, reg); n != 1 {
		t.Errorf("after the first engine, %d may use the gateway; want 1 (last)", n)
	}
	target.SpecPath, target.Profile = "/spec.yaml", model.ProfileAggressive
	if n := mayUseGateway(rs[1:], target, reg); n != 3 {
		t.Errorf("with a document and the aggressive profile, %d; want 3", n)
	}
}

// An engine that streams its results is stopped once its part of the budget is
// spent, rather than left asking for requests that are no longer sent until
// its time runs out, and what it reported is kept as partial. On Juice Shop,
// Nuclei spent its part and then ran for ten minutes, and everything it had
// found was discarded with its timeout.
func TestAStreamingEngineIsStoppedOnceItsPartIsSpent(t *testing.T) {
	defer func(g time.Duration) { spentGrace = g }(spentGrace)
	spentGrace = 10 * time.Millisecond

	f := newFixture(oneResult)
	f.engine.streams = true
	f.runtime.untilCancelled = true
	f.opts.Registry = fakeRegistry(engines.NetworkGateway)
	f.opts.Gateway = func(context.Context, string, int) (Gateway, error) {
		return Gateway{Name: "sulayi-gw-run", Exhausted: func() bool { return true }}, nil
	}
	done := make(chan Outcome, 1)
	go func() { done <- f.run() }()
	select {
	case out := <-done:
		if out.Status != StatusPartial || len(out.Observations) != 1 {
			t.Fatalf("%s (%s), %d observations", out.Status, out.Detail, len(out.Observations))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the engine was not stopped once its part of the budget was spent")
	}

	// An operator's cancellation is still a cancellation, not a spent share.
	g := newFixture(oneResult)
	g.engine.streams = true
	g.runtime.untilCancelled = true
	g.opts.Registry = fakeRegistry(engines.NetworkGateway)
	g.opts.Gateway = func(context.Context, string, int) (Gateway, error) {
		return Gateway{Name: "sulayi-gw-run", Exhausted: func() bool { return false }}, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if out := Run(ctx, g.engine, g.target, g.settings, g.opts); out.Status != StatusBlocked {
		t.Errorf("a cancelled run was %s (%s)", out.Status, out.Detail)
	}
}
