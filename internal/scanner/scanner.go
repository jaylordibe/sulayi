// Package scanner runs external scanning engines and normalizes what they find.
//
// Sulayi does not reimplement Nuclei's template engine, ZAP's active
// scanner or Semgrep's dataflow analysis. Those are mature, specialised and
// maintained by people who do nothing else. What this project owns is the part
// nobody else does: supervising them safely, keeping them inside the
// authorization boundary, preserving where every result came from, and being
// honest about what did not run.
//
// The rule that governs everything here: **an external alert is an observation,
// not a finding.** Nuclei saying "critical" is a statement about a template's
// category. ZAP saying "high confidence" is a statement about ZAP's matcher.
// Neither is evidence that this application is exploitable, and neither may
// promote itself. Only Sulayi's own deterministic verification can do that, and
// where Sulayi has no verification for a class, `observed` is the honest and
// final state (ADR-0005).
package scanner

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/jaylordibe/sulayi/internal/container"
	"github.com/jaylordibe/sulayi/internal/engines"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/proc"
)

// Budgets. Generous for a real scan, bounded against a hostile or broken tool.
const (
	// MaxStdout bounds a structured result document.
	MaxStdout int64 = 64 << 20 // 64 MiB
	// MaxStderr bounds diagnostics.
	MaxStderr int64 = 256 << 10
	// MaxObservations bounds how many results one engine may contribute.
	MaxObservations = 10000
	// MaxStringBytes bounds any single imported string. Engine output is
	// attacker-influenced — a target chooses what appears in a matched response
	// — and it reaches terminals, reports and SARIF viewers.
	MaxStringBytes = 4096
	// DefaultTimeout bounds one engine run.
	DefaultTimeout = 10 * time.Minute
)

// GatewayProxyURL is the HTTP proxy a target-facing engine is given. Inside the
// engine's container it is the only address that answers: the gateway that
// relays to Sulayi's client (ADR-0030).
const GatewayProxyURL = "http://127.0.0.1:8080"

// Capability is a weakness class an engine can look for.
//
// These are the strings the coverage account already uses, so that an engine
// claiming a capability removes exactly the entry it earns from
// classesNotAssessed and nothing more.
type Capability string

// Meta identifies an engine.
type Meta struct {
	// ExitStatusIsError says the integration runs the engine so that it exits
	// 0 whenever it completes, findings or not. Any other status then means
	// the scan failed partway, and results it did produce are kept but claim
	// no coverage.
	ExitStatusIsError bool
	// StreamsResults says the engine writes each result to standard output
	// as it finds it. Such an engine is stopped once its part of the request
	// budget is spent, since nothing it asks for after that is sent, and what
	// it reported until then is imported as a partial result. An engine that
	// writes its report only at the end is left to finish instead.
	StreamsResults bool
	// ID is the engine's registry identifier, e.g. "nuclei".
	ID string
	// Title is a human name for reports.
	Title string
	// Capabilities are the weakness classes this engine can cover *when it runs
	// with the right configuration*. Claiming one is not the same as having
	// covered it; see Normalized.Covered.
	Capabilities []Capability
	// Unlocks describes, for `doctor` and the plan, what this engine adds.
	Unlocks string
}

// Target is what an engine is pointed at.
type Target struct {
	// BaseURL is the authorized origin. For a runtime engine this is the only
	// host it may reach, and it reaches it only through the gateway.
	BaseURL string
	// SourceRoot is an application checkout, for engines that read code.
	SourceRoot string
	// SpecPath is an OpenAPI document on disk, for engines that can import one.
	SpecPath string
	// Profile is the effective assessment safety profile.
	Profile model.Profile
}

// Provenance records what actually ran, so a result can be reproduced and so a
// report never overstates what Sulayi knows about the tool.
type Provenance struct {
	// Engine and Version name the registry entry that ran.
	Engine  string
	Version string
	// Image is the digest-pinned image the engine ran from.
	Image string
	// Arguments is the argument vector, already redacted for display. It is
	// recorded because "which flags ran" is the difference between a scan that
	// covered a class and one that did not.
	Arguments []string
	// RuleSource describes where templates, rules or a database came from,
	// and whether they were pinned. Without it, a result is not reproducible:
	// the same command against a corpus that changed overnight is a different
	// scan.
	RuleSource string
	// Pinned reports that the image ran by a digest the registry approved,
	// that every mounted artefact and archive matched its approved checksum
	// before this run, and that a database was verified against its registry
	// digest when it was fetched (it is not re-hashed before each run). It says
	// what ran is what was approved; it does not say the upstream build is
	// benign.
	Pinned bool
}

// Observation is one normalized external result.
//
// It is deliberately not called a finding. A finding is something Sulayi has an
// opinion about; this is something another tool said.
type Observation struct {
	// RuleID and RuleName identify what fired.
	RuleID   string
	RuleName string
	// Location is a URL, or a file and line for a source scanner.
	Location string
	// Parameter names the implicated input, when the engine says.
	Parameter string
	// Variant tells apart two results of one rule at one location and
	// parameter, such as which of a Nuclei template's matchers fired. It is
	// written by the rule's author, never by the target.
	Variant string
	// SourceSeverity and SourceConfidence are the engine's own values, kept
	// verbatim and never converted.
	SourceSeverity   string
	SourceConfidence string
	// References are the engine's classifications: CWE, CVE, WASC.
	References []string
	// Detail is a short operator-facing description.
	Detail string
	// Evidence is the engine's supporting excerpt, sanitized and bounded. It
	// may be empty: some engines return matched response bytes, which is
	// exactly where a reflected credential would appear.
	Evidence string
}

// Normalized is everything one engine run produced.
type Normalized struct {
	Observations []Observation
	// Covered are the capabilities this run *actually exercised*. An engine
	// that started but ran no relevant rules covers nothing, and saying
	// otherwise would let launching a process count as assessing a class.
	Covered []Capability
	// Limitations are what the engine could not do, in its own terms.
	Limitations []string
	// Partial marks a result that is incomplete but retained.
	Partial bool
}

// Invocation is what an engine asks to have run.
//
// The engine fills the parts of the container specification that are about
// asking it a question — arguments, entrypoint, mounts, literal environment.
// The runner fills the rest: the name, the digest-pinned image, the network,
// the resource limits and the budgets. An engine cannot choose any of those.
type Invocation struct {
	Run        container.RunSpec
	Provenance Provenance
}

// Workspace is a temporary directory for one engine run.
type Workspace struct {
	// Dir is the working directory, created empty and removed afterwards.
	Dir string
	// CACert is the path, inside Dir, of the run's certificate authority for
	// a target-facing engine, which reaches HTTPS targets through the gateway
	// and must trust it. Empty for an engine that does not reach the target.
	CACert string
}

// Engine is one external scanning tool.
//
// The interface is small on purpose. Isolation, budgets, failure accounting
// and provenance belong to this package, identically for every engine; what
// differs between engines is only how to ask them a question and how to read
// the answer.
type Engine interface {
	// Meta identifies the engine.
	Meta() Meta
	// RequiredProfile is the safety profile a run needs. An engine that sends
	// attack traffic must require more than one that reads files.
	RequiredProfile(s Settings) model.Profile
	// Prerequisite says what the run lacks for this engine to be useful,
	// beyond the inputs the registry declares, or "" when nothing is missing.
	Prerequisite(t Target, s Settings) string
	// Invocation builds the container run. It never builds a shell string.
	Invocation(t Target, s Settings, r engines.Resolved, w Workspace) (Invocation, error)
	// Normalize turns captured output into observations.
	//
	// It is given the settings as well as the output because what a run covered
	// depends on what it was asked to do: a ZAP passive scan and a ZAP active
	// scan produce the same report shape and assess entirely different things.
	Normalize(stdout []byte, w Workspace, p Provenance, s Settings) (Normalized, error)
}

// Settings is an engine's operator configuration.
//
// It is deliberately not a generic command specification. There is no
// `command`, no `args` and no `env` an operator can set: that would make
// Sulayi a shell runner wearing a security tool's name, and every hardening in
// this package would become optional.
type Settings struct {
	// Enabled is the operator's choice: nil runs the engine when it is
	// installed and applicable, false never runs it, and true requires it, so
	// that its absence is a blocked row rather than a note in the plan.
	Enabled *bool
	// RuleSource is a template or rule directory the operator supplies.
	RuleSource string
	// TimeoutSeconds bounds the run. Zero uses DefaultTimeout.
	TimeoutSeconds int
	// Severity optionally narrows which severities an engine reports.
	Severity []string
	// Extra carries a small set of engine-specific, validated options. It is
	// never a passthrough for arbitrary flags.
	Extra map[string]string
}

// Required reports whether the operator turned the engine on explicitly.
func (s Settings) Required() bool { return s.Enabled != nil && *s.Enabled }

// Disabled reports whether the operator turned the engine off.
func (s Settings) Disabled() bool { return s.Enabled != nil && !*s.Enabled }

// Timeout returns the effective run timeout.
func (s Settings) Timeout() time.Duration {
	if s.TimeoutSeconds > 0 {
		return time.Duration(s.TimeoutSeconds) * time.Second
	}
	return DefaultTimeout
}

// Status is how an engine run ended.
type Status string

const (
	// StatusCompleted means the engine ran to completion and its output parsed.
	StatusCompleted Status = "completed"
	// StatusPartial means it produced usable but incomplete results.
	StatusPartial Status = "partial"
	// StatusBlocked means it was required, or selected, and produced nothing
	// usable.
	StatusBlocked Status = "blocked"
	// StatusUnavailable means the plan would have selected it but it is not
	// installed, no container runtime is usable, or isolation could not be
	// established. Nothing was asked of it.
	StatusUnavailable Status = "unavailable"
	// StatusSkipped means it was not selected: disabled, not applicable to the
	// inputs, or not permitted by the profile.
	StatusSkipped Status = "skipped"
)

// Outcome is one engine's contribution to an assessment.
type Outcome struct {
	Engine     string
	Status     Status
	Provenance Provenance
	// Observations are what the engine reported, normalized.
	Observations []Observation
	// Covered are the capabilities actually exercised.
	Covered []Capability
	// Cause and Detail explain a blocked or partial run in ledger terms.
	Cause  model.BlockedCause
	Detail string
	// Limitations are what the engine or this integration could not do.
	Limitations []string
	// Stderr is the engine's diagnostics, sanitized and bounded.
	Stderr string
	// Duration is how long the run took.
	Duration time.Duration
}

// Failed reports whether this engine contributed nothing usable.
func (o Outcome) Failed() bool { return o.Status == StatusBlocked }

// sanitize bounds and cleans an engine-supplied string.
func sanitize(s string) string { return proc.Sanitize(s, MaxStringBytes) }

// sanitizeAll cleans a slice, dropping empties and bounding its length.
func sanitizeAll(in []string, max int) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		if c := sanitize(s); c != "" {
			out = append(out, c)
			if len(out) >= max {
				break
			}
		}
	}
	return out
}

// ToFinding converts an observation into a finding in the observed state.
//
// The state is not a parameter. Every path into the finding model from an
// external engine arrives here, and it always produces `observed` — there is no
// argument that could make it produce anything else. If Sulayi later gains
// deterministic verification for a class, that verification promotes the
// finding afterwards, from evidence it gathered itself.
func ToFinding(o Observation, p Provenance, runID string) model.Finding {
	title := o.RuleName
	if title == "" {
		title = o.RuleID
	}
	if title == "" {
		title = p.Engine + " observation"
	}

	actual := o.Detail
	if actual == "" {
		actual = fmt.Sprintf("%s reported %q at %s", p.Engine, o.RuleID, o.Location)
	}
	if o.SourceSeverity != "" {
		actual += fmt.Sprintf(". %s rates this %s in its own scale, which Sulayi has "+
			"not translated: it is the engine's judgement of the rule, not an assessment of this "+
			"application's exposure", p.Engine, o.SourceSeverity)
	}

	// A stable identity, so the same alert keeps it across runs and consumers
	// can deduplicate. The location, parameter and variant are part of it
	// because one rule firing at two places, on two inputs or by two matchers
	// is two findings, not one seen twice.
	id := p.Engine + ":" + o.RuleID
	for _, part := range []string{o.Location, o.Parameter, o.Variant} {
		if part != "" {
			id += ":" + part
		}
	}

	return model.Finding{
		ID:      id,
		CheckID: p.Engine + ":" + o.RuleID,
		Title:   title,
		// Observed, always. An external alert is something another tool said.
		State: model.StateObserved,
		// Sulayi has formed no view, and says so rather than borrowing the
		// engine's scale.
		Severity:   model.SeverityUnassessed,
		Confidence: model.ConfidenceLow,
		CWE:        cweRefs(o.References),
		Expected:   "no result from an external engine is, by itself, evidence that this application is exploitable",
		Actual:     actual,
		External: &model.ExternalSource{
			Engine:         p.Engine,
			EngineVersion:  p.Version,
			Image:          p.Image,
			RunID:          runID,
			RuleID:         o.RuleID,
			RuleName:       o.RuleName,
			Severity:       o.SourceSeverity,
			Confidence:     o.SourceConfidence,
			Location:       o.Location,
			Parameter:      o.Parameter,
			References:     o.References,
			RuleProvenance: p.RuleSource,
		},
		Verification: model.VerificationRecord{
			Strategy:  "external-engine-import",
			Performed: false,
			Result: "imported from " + p.Engine + " and not verified by Sulayi. It stays " +
				"observed: this project does not promote another tool's alert on that tool's own " +
				"confidence, and has no deterministic verification for this weakness class",
			Unavailable: []string{
				"sulayi-verification: Sulayi has no deterministic check for this class, " +
					"so it cannot establish whether the reported condition is exploitable here",
			},
		},
		Remediation: "Triage this against the engine's own documentation for " + o.RuleID +
			". It has not been confirmed by Sulayi.",
	}
}

// cweRefs extracts CWE identifiers from an engine's references.
func cweRefs(refs []string) []string {
	var out []string
	for _, r := range refs {
		if strings.HasPrefix(strings.ToUpper(r), "CWE-") {
			out = append(out, strings.ToUpper(r))
		}
	}
	sort.Strings(out)
	return out
}
