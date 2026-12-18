// Package report renders an assessment result into published formats.
//
// This package owns the wire schema. The domain model deliberately carries no
// struct tags, so renaming an internal field is never a breaking change to
// anything a consumer parses. Everything published passes through the DTOs here.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jaylordibe/sulayi/internal/adapter"
	"github.com/jaylordibe/sulayi/internal/engine"
	"github.com/jaylordibe/sulayi/internal/identity"
	"github.com/jaylordibe/sulayi/internal/model"
	"github.com/jaylordibe/sulayi/internal/scanner"
)

// SchemaVersion identifies the output contract. It is the first field of every
// document so a consumer can dispatch on it before parsing anything else.
//
// Consumers must treat an unrecognised blocked cause, outcome or finding state
// as blocked rather than as success. Within a major version, fields are added
// but never removed or repurposed.
const SchemaVersion = "sulayi.report/v1"

// AlphaSchemaVersion is the report version v0.4.0 wrote. Its shape and finding
// ids are exactly v1's, so a v0.4.0 report is a usable baseline.
const AlphaSchemaVersion = "sulayi.report/v1alpha5"

// Document is the JSON report.
type Document struct {
	SchemaVersion string `json:"schemaVersion"`
	Tool          Tool   `json:"tool"`
	Run           Run    `json:"run"`

	// Assurance is deliberately the first substantive section. A reader who
	// stops after one paragraph must not come away believing more than the
	// evidence supports.
	Assurance Assurance `json:"assurance"`

	Surface Surface `json:"surface"`
	// Identities records what was known about each configured principal. It
	// carries no credential, no credential length and no fingerprint: an
	// identity's id is publishable, and its material never is.
	Identities []Identity `json:"identities"`
	// Ownership accounts for the cross-owner boundaries this run exercised and
	// states plainly what they do not cover.
	Ownership Ownership `json:"ownership"`
	// Adapters records what framework adapters contributed and what they could
	// not determine. It carries source locations, never source contents.
	Adapters AdapterAccount `json:"adapters"`
	// Engines records what each external scanning engine did, and what it did
	// not. An engine that failed assessed nothing, and that must not read the
	// same as an engine that found nothing.
	Engines  EngineAccount   `json:"engines"`
	Findings []Finding       `json:"findings"`
	Coverage []CoverageEntry `json:"coverage"`

	ToolFailures []string `json:"toolFailures"`
	// CleanupIncomplete names fixtures that may still be modified.
	CleanupIncomplete []string `json:"cleanupIncomplete"`
	// Verification is present when this run re-ran one earlier finding.
	Verification *RunVerification `json:"verification,omitempty"`
	// Records lists every record the run created as its identities, and
	// whether each was removed and the removal verified.
	Records            []Record `json:"records"`
	OutOfScopeHosts    []string `json:"outOfScopeHosts"`
	ClassesNotAssessed []string `json:"classesNotAssessed"`
	// Classes is the capability matrix: each weakness class, what in Sulayi
	// and among the registered engines can assess it, and what did.
	Classes []ClassAccount `json:"classes"`
}

// ClassAccount is one weakness class in the capability matrix.
type ClassAccount struct {
	Class string `json:"class"`
	// Status is assessed, partial or not-assessed in this run.
	Status     string   `json:"status"`
	Checks     []string `json:"checks,omitempty"`
	Engines    []string `json:"engines,omitempty"`
	AssessedBy []string `json:"assessedBy,omitempty"`
}

// Record is one record Sulayi created, or tried to create, through the
// application's own API.
type Record struct {
	Type    string `json:"type"`
	Owner   string `json:"owner"`
	ID      string `json:"id,omitempty"`
	URL     string `json:"url,omitempty"`
	Created bool   `json:"created"`
	Removed bool   `json:"removed"`
	Problem string `json:"problem,omitempty"`
}

// Tool identifies the producer.
type Tool struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Run describes the assessment.
type Run struct {
	ID                     string      `json:"id"`
	Target                 string      `json:"target"`
	TargetName             string      `json:"targetName,omitempty"`
	Profile                string      `json:"profile"`
	StartedAt              time.Time   `json:"startedAt"`
	FinishedAt             time.Time   `json:"finishedAt"`
	Scope                  []string    `json:"scope"`
	AllowsPrivateAddresses bool        `json:"allowsPrivateAddresses"`
	Environment            Environment `json:"environment"`
	// StoppedEarly says why the assessment ended before finishing its plan.
	StoppedEarly string `json:"stoppedEarly,omitempty"`
	// BaselineRunID is the run whose findings this one was compared with.
	BaselineRunID string `json:"baselineRunId,omitempty"`
	// Requests is what the assessment sent to the target, against its limit.
	Requests        int `json:"requests"`
	RequestLimit    int `json:"requestLimit"`
	CleanupRequests int `json:"cleanupRequests"`
}

// Environment records stated deviations from production, as facts rather than a
// score. A numeric "fidelity percentage" would invent precision nobody has.
type Environment struct {
	Name        string   `json:"name,omitempty"`
	Differences []string `json:"differences,omitempty"`
}

// Assurance states plainly what this run does and does not support.
type Assurance struct {
	// Statement is the sentence that must survive being quoted alone.
	Statement string `json:"statement"`
	// SurfaceCompleteness explains the limits of the denominator.
	SurfaceCompleteness string `json:"surfaceCompleteness"`
	// ExecutedChecks, BlockedChecks and UntestedSurface summarise the ledger.
	ExecutedChecks  int `json:"executedChecks"`
	BlockedChecks   int `json:"blockedChecks"`
	UntestedSurface int `json:"untestedSurface"`
	// ConfirmedFindings and SuspectedFindings are counted separately, because
	// conflating them is how a suspicion becomes a claim.
	ConfirmedFindings int `json:"confirmedFindings"`
	SuspectedFindings int `json:"suspectedFindings"`
	// AuthenticatedControl states what the run could establish about identities,
	// because whether an authenticated baseline existed bounds how far any
	// authorization conclusion in this report can go.
	AuthenticatedControl string `json:"authenticatedControl"`
}

// Identity is a configured principal and what was established about it.
type Identity struct {
	ID    string `json:"id"`
	Label string `json:"label,omitempty"`
	// Role is what the identity is in the application. Reported only.
	Role string `json:"role,omitempty"`
	// Scheme is the authentication mechanism, e.g. bearer.
	Scheme string `json:"scheme,omitempty"`
	// CredentialSource names where the credential was read from, by location.
	// A location is not a secret; the value it points at is, and is absent.
	CredentialSource string `json:"credentialSource,omitempty"`
	// Usable reports whether a credential was resolved at all.
	Usable bool `json:"usable"`
	// Problem explains an unusable identity or a failed canary.
	Problem string `json:"problem,omitempty"`
	// LivenessMonitored reports whether a canary is configured. Without one an
	// expiry during the run could not have been detected, which bounds every
	// conclusion drawn from this identity.
	LivenessMonitored bool     `json:"livenessMonitored"`
	Liveness          string   `json:"liveness"`
	LastGoodAt        string   `json:"lastGoodAt,omitempty"`
	FirstBadAt        string   `json:"firstBadAt,omitempty"`
	CanaryProbes      int      `json:"canaryProbes"`
	Warnings          []string `json:"warnings,omitempty"`
	// Reauthentications counts sign-ins after the first.
	Reauthentications int `json:"reauthentications,omitempty"`
	// UntrustedIntervals are the periods in which this identity's results
	// were withdrawn because its credential may not have been valid.
	UntrustedIntervals []Interval `json:"untrustedIntervals,omitempty"`
}

// Ownership is the cross-owner account.
//
// It carries no percentage. The number of ownership boundaries an application
// has is unknown and unknowable from a specification, so a percentage would need
// a denominator nobody has. What can be stated truthfully is which boundaries
// were exercised.
type Ownership struct {
	// Statement says in words what the numbers do and do not mean.
	Statement string `json:"statement"`
	// BoundariesVerified counts cross-owner units that reached a conclusion.
	BoundariesVerified int `json:"boundariesVerified"`
	BoundariesBlocked  int `json:"boundariesBlocked"`
	BoundariesUntested int `json:"boundariesUntested"`
	// Findings counts cross-owner findings.
	Findings int `json:"findings"`
	// Tested lists each exercised tuple, so a reader can see the actual extent
	// rather than inferring it from a count.
	Tested []string `json:"tested"`
}

// AdapterAccount is the framework-adapter section of a report.
//
// It exists so a reader can tell how a security expectation was arrived at. A
// static inference drawn from route files and a runtime answer from the
// framework itself are not the same claim, and neither is evidence that a
// control actually works — that is what the runtime checks establish.
type AdapterAccount struct {
	// Statement says in words what adapter facts do and do not mean.
	Statement string `json:"statement"`
	// Corroborated, Added and Conflicting count how adapter facts related to
	// what the specification already said.
	Corroborated int `json:"corroborated"`
	Added        int `json:"added"`
	Conflicting  int `json:"conflicting"`
	Undetermined int `json:"undetermined"`
	// Conflicts describe each disagreement between sources, in full. A
	// disagreement between two of the application's own artefacts is a finding
	// about the application, not a detail to summarise away.
	Conflicts []AdapterConflict `json:"conflicts,omitempty"`
	// Failures name adapters that produced nothing usable.
	Failures []string `json:"failures,omitempty"`
	// Limitations are what the adapters said they could not determine.
	Limitations []string `json:"limitations,omitempty"`
	// UnmatchedOperations are routes an adapter reported that the specification
	// does not contain. They are recorded and not tested.
	UnmatchedOperations []string `json:"operationsOutsideSpecification,omitempty"`
}

// AdapterConflict is one disagreement between sources about one operation.
type AdapterConflict struct {
	OperationID string `json:"operationId"`
	Kind        string `json:"kind"`
	Adapter     string `json:"adapter"`
	// Provenance is the grade the adapter's extraction method earns.
	Provenance string `json:"provenance"`
	Detail     string `json:"detail"`
	// Source locates the application code behind the adapter's claim.
	Source string `json:"source,omitempty"`
}

// EngineAccount is the external-engine section of a report.
type EngineAccount struct {
	// Statement says in words what engine results do and do not mean.
	Statement string `json:"statement"`
	// Runs describes each engine that was enabled.
	Runs []EngineRun `json:"runs,omitempty"`
	// Failures name engines that produced nothing usable.
	Failures []string `json:"failures,omitempty"`
	// Limitations are what the engines could not do.
	Limitations []string `json:"limitations,omitempty"`
}

// EngineRun is one external engine's execution record.
type EngineRun struct {
	Engine  string `json:"engine"`
	Status  string `json:"status"`
	Version string `json:"version,omitempty"`
	// Image is the digest-pinned image the engine ran from.
	Image string `json:"image,omitempty"`
	// Pinned is true when the image ran by a digest the engine registry
	// approved and every mounted artefact matched its approved checksum. It
	// says what ran is what was approved, not that the upstream build is
	// benign.
	Pinned bool `json:"pinned"`
	// RuleSource identifies the templates or rules that ran, which is what
	// makes a result reproducible.
	RuleSource string `json:"ruleSource,omitempty"`
	// Arguments is the redacted argument vector.
	Arguments []string `json:"arguments,omitempty"`
	Cause     string   `json:"cause,omitempty"`
	Detail    string   `json:"detail,omitempty"`
	// Observations counts what it contributed.
	Observations int   `json:"observations"`
	DurationMS   int64 `json:"durationMs"`
}

// Surface describes what was discovered and how much it can be trusted.
type Surface struct {
	SpecDerived    bool     `json:"specDerived"`
	Source         Source   `json:"source"`
	Title          string   `json:"title,omitempty"`
	SpecVersion    string   `json:"specVersion,omitempty"`
	OperationCount int      `json:"operationCount"`
	Oracle         Oracle   `json:"oracle"`
	ExternalRefs   []string `json:"refusedExternalReferences,omitempty"`
	Warnings       []string `json:"warnings,omitempty"`
	// Discovery accounts for surface the specification does not describe.
	Discovery DiscoveryAccount `json:"discovery"`
	// Sources says where a surface came from when it is not, or not only, a
	// specification: a browser recording, crawling, and the access policy.
	Sources SurfaceSources `json:"sources"`
}

// DiscoveryAccount is what discovery of undocumented surface established.
//
// There is deliberately no percentage anywhere in this structure. A completeness
// figure needs a denominator, and the total number of routes an application
// serves is precisely the unknown this whole feature exists because of.
// "12 paths found" is a fact; "80% of the surface discovered" would be a number
// invented to look like one.
type DiscoveryAccount struct {
	// Statement says in words what these numbers do and do not mean.
	Statement string `json:"statement"`
	// SpecificationOperations counts operations the specification declared.
	SpecificationOperations int `json:"specificationOperations"`
	// AdapterOperations counts operations a framework adapter found that the
	// specification omits, and which were adopted into the assessed surface.
	AdapterOperations []string `json:"adapterOperations,omitempty"`
	// PathCandidates are discovered paths no source describes.
	PathCandidates []PathCandidate `json:"pathCandidates,omitempty"`
	// Corroborated records discovered paths that a known operation covers.
	Corroborated []Corroboration `json:"corroborated,omitempty"`
	// OffOriginReferences are URLs the application pointed at outside its own
	// origin. They were recorded and never contacted.
	OffOriginReferences []PathCandidate `json:"offOriginReferences,omitempty"`
	// Sources records each discovery source and what it did.
	Sources []DiscoverySource `json:"sources,omitempty"`
	// Incomplete reports that a budget stopped discovery. When true, every
	// count above is a floor.
	Incomplete bool `json:"incomplete"`
	// Limitations are what discovery could not establish.
	Limitations []string `json:"limitations,omitempty"`
	// Requests and Bytes record what discovery cost the target.
	Requests int   `json:"requests"`
	Bytes    int64 `json:"bytes"`
}

// PathCandidate is one discovered path.
type PathCandidate struct {
	// Path is structural only: no query string and no fragment, because a
	// discovered URL is a likely place to find a token or a signed parameter.
	Path string `json:"path,omitempty"`
	// Method is present only when a source genuinely established one. It is
	// never inferred from the path.
	Method string `json:"method,omitempty"`
	// Reference is the off-origin URL, for references outside the target.
	Reference string   `json:"reference,omitempty"`
	Sources   []Source `json:"sources"`
}

// Corroboration links a discovered path to the operation it confirms.
type Corroboration struct {
	OperationID string   `json:"operationId"`
	Path        string   `json:"path"`
	Sources     []Source `json:"sources"`
}

// DiscoverySource records one source's outcome.
type DiscoverySource struct {
	Kind string `json:"kind"`
	// Consulted reports whether the source was actually read. A source that
	// could not be reached and a source that found nothing are different facts.
	Consulted bool   `json:"consulted"`
	Found     int    `json:"found"`
	Truncated bool   `json:"truncated,omitempty"`
	Problem   string `json:"problem,omitempty"`
}

// Source records where a fact came from.
type Source struct {
	Kind       string    `json:"kind"`
	Ref        string    `json:"ref,omitempty"`
	ObservedAt time.Time `json:"observedAt"`
}

// Oracle grades the expectation source.
type Oracle struct {
	Level      string `json:"level"`
	Provenance string `json:"provenance"`
	Detail     string `json:"detail"`
	Protected  int    `json:"protectedOperations"`
	Public     int    `json:"publicOperations"`
	Unstated   int    `json:"unstatedOperations"`
}

// Finding is a published finding.
type Finding struct {
	ID          string   `json:"id"`
	CheckID     string   `json:"checkId"`
	Title       string   `json:"title"`
	State       string   `json:"state"`
	Severity    string   `json:"severity"`
	Confidence  string   `json:"confidence"`
	CWE         []string `json:"cwe,omitempty"`
	OWASP       []string `json:"owasp,omitempty"`
	OperationID string   `json:"operationId,omitempty"`
	IdentityID  string   `json:"identityId,omitempty"`
	Parameter   string   `json:"parameter,omitempty"`
	ResourceID  string   `json:"resourceId,omitempty"`
	OwnerID     string   `json:"ownerIdentityId,omitempty"`
	// External carries the engine's own account of an imported observation.
	// Its severity and confidence are the engine's scales, not Sulayi's.
	External *ExternalSource `json:"externalSource,omitempty"`
	// InBaseline is true when the baseline run named in run.baselineRunId
	// reported a finding with this id. The policy does not fail on it.
	InBaseline bool `json:"inBaseline,omitempty"`
	// Related are findings from another engine about the same place and
	// weakness. Agreement between engines is not verification; nothing about
	// this finding changes because of it.
	Related      []string     `json:"related,omitempty"`
	Expected     string       `json:"expected"`
	Actual       string       `json:"actual"`
	EvidenceRefs []string     `json:"evidenceRefs,omitempty"`
	Verification Verification `json:"verification"`
	Remediation  string       `json:"remediation,omitempty"`
	Reproduction []string     `json:"reproduction,omitempty"`
	// Ref is a short reference to the finding for `sulayi verify`.
	Ref string `json:"ref"`
	// Recipe is what `sulayi verify` re-runs. Absent for an imported
	// observation, which cannot be re-run.
	Recipe *Recipe `json:"recipe,omitempty"`
}

// Recipe is a finding's re-run recipe (ADR-0024). It carries ids, never a
// credential or a response.
type Recipe struct {
	CheckID   string          `json:"checkId"`
	Operation RecipeOperation `json:"operation"`
	// IdentityID is the identity that should have been refused.
	IdentityID string `json:"identityId,omitempty"`
	// OwnerIdentityID is the owner, or the allowed identity of the baseline.
	OwnerIdentityID string         `json:"ownerIdentityId,omitempty"`
	Fixture         *RecipeFixture `json:"fixture,omitempty"`
}

// RecipeOperation is the operation as it was assessed, without its host.
type RecipeOperation struct {
	ID           string      `json:"id"`
	Method       string      `json:"method"`
	PathTemplate string      `json:"pathTemplate"`
	BasePath     string      `json:"basePath,omitempty"`
	Parameters   []Parameter `json:"parameters,omitempty"`
	// SecurityDeclared distinguishes "nothing was stated" from "declared
	// public", which an empty list alone cannot.
	SecurityDeclared bool       `json:"securityDeclared"`
	Security         [][]string `json:"security,omitempty"`
	Sources          []string   `json:"sources,omitempty"`
}

// Parameter is one declared operation parameter.
type Parameter struct {
	Name     string `json:"name"`
	In       string `json:"in"`
	Required bool   `json:"required,omitempty"`
	// Observed is the value an observed path parameter was seen with, the id
	// that used to be part of the observed path (ADR-0029).
	Observed string `json:"observed,omitempty"`
}

// RecipeFixture names the resource a finding was produced through.
type RecipeFixture struct {
	ID         string `json:"id"`
	Type       string `json:"type,omitempty"`
	Owner      string `json:"owner,omitempty"`
	Provenance string `json:"provenance,omitempty"`
}

// RunVerification links a re-run to the finding it re-ran.
type RunVerification struct {
	OfRun     string `json:"ofRun"`
	OfFinding string `json:"ofFinding"`
	Ref       string `json:"ref"`
	Verdict   string `json:"verdict"`
	Detail    string `json:"detail"`
}

// Ref is a finding's short reference: the first 12 hex digits of the SHA-256
// of its id. Ids carry spaces and colons; a ref is what a person types.
func Ref(findingID string) string {
	sum := sha256.Sum256([]byte(findingID))
	return hex.EncodeToString(sum[:])[:12]
}

func recipeOf(r *model.Recipe) *Recipe {
	if r == nil {
		return nil
	}
	op := RecipeOperation{ID: r.Operation.ID, Method: r.Operation.Method, PathTemplate: r.Operation.PathTemplate,
		BasePath: r.Operation.BasePath, SecurityDeclared: r.Operation.Security != nil}
	for _, p := range r.Operation.Parameters {
		op.Parameters = append(op.Parameters, Parameter{Name: p.Name, In: p.In, Required: p.Required,
			Observed: p.Observed})
	}
	for _, req := range r.Operation.Security {
		op.Security = append(op.Security, append([]string{}, req.Schemes...))
	}
	for _, k := range r.Operation.SourceKinds {
		op.Sources = append(op.Sources, string(k))
	}
	out := &Recipe{CheckID: r.CheckID, Operation: op, IdentityID: r.IdentityID, OwnerIdentityID: r.OwnerIdentityID}
	if r.Fixture != nil {
		f := RecipeFixture(*r.Fixture)
		out.Fixture = &f
	}
	return out
}

// Model returns the recipe in the model's form.
func (r Recipe) Model() model.Recipe {
	op := model.RecipeOperation{ID: r.Operation.ID, Method: r.Operation.Method,
		PathTemplate: r.Operation.PathTemplate, BasePath: r.Operation.BasePath}
	for _, p := range r.Operation.Parameters {
		mp := model.Parameter{Name: p.Name, In: p.In, Required: p.Required}
		if p.In == "path" {
			mp.Observed = p.Observed
		}
		op.Parameters = append(op.Parameters, mp)
	}
	if r.Operation.SecurityDeclared {
		op.Security = []model.SecurityRequirement{}
		for _, schemes := range r.Operation.Security {
			op.Security = append(op.Security, model.SecurityRequirement{Schemes: append([]string{}, schemes...)})
		}
	}
	for _, k := range r.Operation.Sources {
		op.SourceKinds = append(op.SourceKinds, model.SourceKind(k))
	}
	out := model.Recipe{CheckID: r.CheckID, Operation: op, IdentityID: r.IdentityID, OwnerIdentityID: r.OwnerIdentityID}
	if r.Fixture != nil {
		f := model.RecipeFixture(*r.Fixture)
		out.Fixture = &f
	}
	return out
}

// ExternalSource is an imported result's provenance.
type ExternalSource struct {
	Engine        string `json:"engine"`
	EngineVersion string `json:"engineVersion,omitempty"`
	Image         string `json:"image,omitempty"`
	RunID         string `json:"runId,omitempty"`
	RuleID        string `json:"ruleId"`
	RuleName      string `json:"ruleName,omitempty"`
	// Severity and Confidence are the engine's own values, unconverted. Sulayi's
	// severity for these findings is "unassessed", which is the
	// truthful answer: it has not judged them.
	Severity       string   `json:"sourceSeverity,omitempty"`
	Confidence     string   `json:"sourceConfidence,omitempty"`
	Location       string   `json:"location,omitempty"`
	Parameter      string   `json:"parameter,omitempty"`
	References     []string `json:"references,omitempty"`
	RuleProvenance string   `json:"ruleProvenance,omitempty"`
}

// Verification explains how far a hypothesis was tested.
type Verification struct {
	Strategy    string             `json:"strategy"`
	Performed   bool               `json:"performed"`
	Result      string             `json:"result,omitempty"`
	Steps       []VerificationStep `json:"steps,omitempty"`
	Unavailable []string           `json:"unavailable,omitempty"`
}

// VerificationStep is one discriminator and its result.
type VerificationStep struct {
	Name   string `json:"name"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail,omitempty"`
}

// CoverageEntry is one ledger row.
type CoverageEntry struct {
	Dimension    string   `json:"dimension"`
	Subject      string   `json:"subject"`
	CheckID      string   `json:"checkId,omitempty"`
	IdentityID   string   `json:"identityId,omitempty"`
	ResourceID   string   `json:"resourceId,omitempty"`
	OwnerID      string   `json:"ownerIdentityId,omitempty"`
	Disposition  string   `json:"disposition"`
	Cause        string   `json:"cause,omitempty"`
	Detail       string   `json:"detail,omitempty"`
	EvidenceRefs []string `json:"evidenceRefs,omitempty"`
}

// Build maps an engine result onto the published schema.
func Build(res engine.Result, version string) Document {
	doc := Document{
		SchemaVersion: SchemaVersion,
		Tool:          Tool{Name: "sulayi", Version: version},
		Run: Run{
			ID:                     res.RunID,
			Target:                 res.Target,
			TargetName:             res.TargetName,
			Profile:                string(res.Profile),
			StartedAt:              res.StartedAt,
			FinishedAt:             res.FinishedAt,
			Scope:                  nonNil(res.ScopeEntries),
			AllowsPrivateAddresses: res.AllowPrivate,
			StoppedEarly:           res.StoppedEarly,
			BaselineRunID:          res.BaselineRunID,
			Requests:               res.Requests,
			RequestLimit:           res.RequestLimit,
			CleanupRequests:        res.CleanupRequests,
			Environment: Environment{
				Name:        res.Environment.Name,
				Differences: res.Environment.Differences,
			},
		},
		Surface: Surface{
			SpecDerived: res.Surface.SpecDerived,
			Sources:     surfaceSources(res.Surface),
			Source: Source{
				Kind:       string(res.Surface.SpecSource.Kind),
				Ref:        res.Surface.SpecSource.Ref,
				ObservedAt: res.Surface.SpecSource.ObservedAt,
			},
			Title:          res.Surface.SpecTitle,
			SpecVersion:    res.Surface.SpecVersion,
			OperationCount: len(res.Surface.Operations),
			Oracle: Oracle{
				Level:      string(res.Surface.Fidelity.Level),
				Provenance: string(res.Surface.Fidelity.Provenance),
				Detail:     res.Surface.Fidelity.Detail,
				Protected:  res.Surface.Fidelity.Protected,
				Public:     res.Surface.Fidelity.Public,
				Unstated:   res.Surface.Fidelity.Silent,
			},
			ExternalRefs: res.Surface.ExternalRefs,
			Warnings:     res.Surface.Warnings,
			Discovery:    buildDiscovery(res),
		},
		Findings:           make([]Finding, 0, len(res.Findings)),
		Identities:         make([]Identity, 0, len(res.Identities)),
		Coverage:           make([]CoverageEntry, 0, len(res.Coverage)),
		ToolFailures:       nonNil(res.ToolFailures),
		CleanupIncomplete:  nonNil(res.CleanupIncomplete),
		OutOfScopeHosts:    nonNil(res.OutOfScopeHosts),
		ClassesNotAssessed: nonNil(res.ClassesNotAssessed),
	}

	for _, st := range res.Identities {
		doc.Identities = append(doc.Identities, Identity{
			ID:                 st.ID,
			Label:              st.Label,
			Scheme:             string(st.Scheme),
			CredentialSource:   st.Source,
			Usable:             st.Usable,
			Problem:            st.Problem,
			LivenessMonitored:  st.Monitored,
			Liveness:           string(st.Liveness),
			LastGoodAt:         timeOrEmpty(st.LastGood),
			FirstBadAt:         timeOrEmpty(st.FirstBad),
			CanaryProbes:       st.Probes,
			Warnings:           st.Warnings,
			Role:               st.Role,
			Reauthentications:  st.Reauthentications,
			UntrustedIntervals: intervals(st.AllWindows()),
		})
	}

	for _, f := range res.Findings {
		doc.Findings = append(doc.Findings, Finding{
			ID:           f.ID,
			CheckID:      f.CheckID,
			Title:        f.Title,
			State:        string(f.State),
			Severity:     string(f.Severity),
			Confidence:   string(f.Confidence),
			CWE:          f.CWE,
			OWASP:        f.OWASP,
			OperationID:  f.OperationID,
			IdentityID:   f.IdentityID,
			Parameter:    f.Parameter,
			ResourceID:   f.ResourceID,
			OwnerID:      f.OwnerIdentityID,
			External:     externalSource(f.External),
			Related:      f.Related,
			InBaseline:   f.InBaseline,
			Expected:     f.Expected,
			Actual:       f.Actual,
			EvidenceRefs: f.EvidenceRefs,
			Verification: Verification{
				Strategy:    f.Verification.Strategy,
				Performed:   f.Verification.Performed,
				Result:      f.Verification.Result,
				Steps:       toSteps(f.Verification.Steps),
				Unavailable: f.Verification.Unavailable,
			},
			Remediation:  f.Remediation,
			Reproduction: f.Reproduction,
			Ref:          Ref(f.ID),
			Recipe:       recipeOf(f.Recipe),
		})
	}
	if v := res.Verification; v != nil {
		doc.Verification = &RunVerification{OfRun: v.OfRun, OfFinding: v.OfFinding, Ref: v.Ref,
			Verdict: string(v.Verdict), Detail: v.Detail}
	}

	for _, e := range res.Coverage {
		doc.Coverage = append(doc.Coverage, CoverageEntry{
			Dimension:    e.Dimension,
			Subject:      e.Subject,
			CheckID:      e.CheckID,
			IdentityID:   e.IdentityID,
			ResourceID:   e.ResourceID,
			OwnerID:      e.OwnerIdentityID,
			Disposition:  string(e.Disposition),
			Cause:        string(e.Cause),
			Detail:       e.Detail,
			EvidenceRefs: e.EvidenceRefs,
		})
	}

	doc.Records = make([]Record, 0, len(res.Records))
	for _, r := range res.Records {
		doc.Records = append(doc.Records, Record{Type: r.Type, Owner: r.Owner, ID: r.ID, URL: r.URL,
			Created: r.Created, Removed: r.Removed, Problem: r.Problem})
	}
	doc.Adapters = buildAdapterAccount(res.Surface)
	doc.Engines = buildEngineAccount(res.Engines)
	doc.Classes = []ClassAccount{}
	for _, c := range res.Classes {
		doc.Classes = append(doc.Classes, ClassAccount{Class: c.Class, Status: string(c.Status),
			Checks: c.Checks, Engines: c.Engines, AssessedBy: c.AssessedBy})
	}
	doc.Ownership = Ownership{
		Statement:          res.Ownership.Statement,
		BoundariesVerified: res.Ownership.Verified,
		BoundariesBlocked:  res.Ownership.Blocked,
		BoundariesUntested: res.Ownership.Untested,
		Findings:           res.Ownership.Findings,
		Tested:             nonNil(res.Ownership.Boundaries),
	}
	doc.Assurance = buildAssurance(res)
	return doc
}

// timeOrEmpty renders a timestamp, or nothing when it was never set. A zero
// time rendered as "0001-01-01T00:00:00Z" reads as a real observation.
func timeOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

func toSteps(in []model.VerificationStep) []VerificationStep {
	if len(in) == 0 {
		return nil
	}
	out := make([]VerificationStep, 0, len(in))
	for _, s := range in {
		out = append(out, VerificationStep{Name: s.Name, Passed: s.Passed, Detail: s.Detail})
	}
	return out
}

// buildAssurance writes the sentence that must survive being quoted alone.
func buildAssurance(res engine.Result) Assurance {
	a := Assurance{
		ExecutedChecks: res.ExecutedCount(),
		BlockedChecks:  res.BlockedCount(),
	}
	for _, e := range res.Coverage {
		// Count untested assessment work only, on the same rule as the executed
		// and blocked counts: an identity row is a precondition, not surface.
		if e.Disposition == model.DispositionUntested && engine.IsAssessmentWork(e.Dimension) {
			a.UntestedSurface++
		}
	}
	for _, f := range res.Findings {
		switch f.State {
		case model.StateConfirmed:
			a.ConfirmedFindings++
		case model.StateSuspected:
			a.SuspectedFindings++
		}
	}

	a.SurfaceCompleteness = surfaceCompletenessStatement(res)

	a.AuthenticatedControl = authenticatedControlStatement(res)

	switch {
	case a.ExecutedChecks == 0:
		a.Statement = "This assessment executed no checks. It establishes nothing about the " +
			"security of the target. See the coverage ledger for why each planned item did not run."
	default:
		a.Statement = "This assessment ran a limited set of checks against a specification-derived " +
			"attack surface. It does not establish that the target is secure. Absence of findings " +
			"here means only that these checks, against these operations, produced none — see " +
			"classesNotAssessed for weakness classes nothing in this run examined."
	}
	return a
}

// buildAdapterAccount summarises what adapters contributed.
func buildAdapterAccount(s engine.Surface) AdapterAccount {
	a := AdapterAccount{
		Failures:            nonNil(s.AdapterFailures),
		Limitations:         nonNil(s.AdapterLimitations),
		UnmatchedOperations: nonNil(s.AdapterUnmatched),
	}
	for _, m := range s.AdapterMerges {
		switch m.Agreement {
		case adapter.AgreementCorroborated:
			a.Corroborated++
		case adapter.AgreementNew:
			a.Added++
		case adapter.AgreementUnknown:
			a.Undetermined++
		case adapter.AgreementConflict:
			a.Conflicting++
			c := AdapterConflict{
				OperationID: m.OperationID,
				Kind:        string(m.Kind),
				Adapter:     m.Adapter,
				Provenance:  string(m.Provenance),
				Detail:      m.Detail,
			}
			if m.Evidence.File != "" {
				c.Source = m.Evidence.File
				if m.Evidence.Line > 0 {
					c.Source = fmt.Sprintf("%s:%d", m.Evidence.File, m.Evidence.Line)
				}
			}
			a.Conflicts = append(a.Conflicts, c)
		}
	}

	switch {
	case len(s.AdapterMerges) == 0 && len(s.AdapterFailures) == 0:
		a.Statement = "No framework adapter ran, so every expectation in this report comes from " +
			"the specification or from configuration."
	case len(s.AdapterFailures) > 0 && len(s.AdapterMerges) == 0:
		a.Statement = "Every configured framework adapter failed, so no framework-derived " +
			"expectation was added. This does not mean the application has no authorization " +
			"controls; it means none were read."
	case a.Conflicting > 0:
		a.Statement = fmt.Sprintf("A framework adapter and the specification disagree about %d "+
			"operation(s). Neither is used as an oracle for those, because choosing between two "+
			"of the application's own artefacts with no evidence would be a guess. Adapter facts "+
			"are expectations about what should happen, never evidence that a control works.",
			a.Conflicting)
	default:
		a.Statement = "Framework adapters contributed expectations about what the application " +
			"should enforce. An adapter fact is an expectation, not evidence: whether a control " +
			"actually works is established by the runtime checks, not by reading source."
	}
	return a
}

// externalSource maps imported provenance onto the wire format.
func externalSource(e *model.ExternalSource) *ExternalSource {
	if e == nil {
		return nil
	}
	return &ExternalSource{
		Engine: e.Engine, EngineVersion: e.EngineVersion, Image: e.Image,
		RunID: e.RunID, RuleID: e.RuleID, RuleName: e.RuleName,
		Severity: e.Severity, Confidence: e.Confidence,
		Location: e.Location, Parameter: e.Parameter,
		References: e.References, RuleProvenance: e.RuleProvenance,
	}
}

// buildEngineAccount summarises what the external engines did.
func buildEngineAccount(c scanner.Collection) EngineAccount {
	a := EngineAccount{
		Statement:   c.Statement(),
		Failures:    nonNil(c.Failures),
		Limitations: nonNil(c.Limitations),
	}
	for _, o := range c.Outcomes {
		a.Runs = append(a.Runs, EngineRun{
			Engine:       o.Engine,
			Status:       string(o.Status),
			Version:      o.Provenance.Version,
			Image:        o.Provenance.Image,
			Pinned:       o.Provenance.Pinned,
			RuleSource:   o.Provenance.RuleSource,
			Arguments:    o.Provenance.Arguments,
			Cause:        string(o.Cause),
			Detail:       o.Detail,
			Observations: len(o.Observations),
			DurationMS:   o.Duration.Milliseconds(),
		})
	}
	return a
}

// authenticatedControlStatement says what the run could establish about the
// identities it was given.
//
// This sentence exists because "no confirmed findings" means something very
// different depending on whether an authenticated baseline was available. A
// reader who does not know which case they are in cannot interpret the rest of
// the report.
func authenticatedControlStatement(res engine.Result) string {
	if len(res.Identities) == 0 {
		return "No identity was configured, so no authenticated control request was made. " +
			"No finding can reach confirmed without one, and every authorization conclusion here " +
			"rests on unauthenticated observation alone."
	}
	var usable, monitored, bad int
	for _, st := range res.Identities {
		if st.Usable {
			usable++
		}
		if st.Monitored {
			monitored++
		}
		if st.Liveness == identity.LivenessBad {
			bad++
		}
	}
	switch {
	case usable == 0:
		return "An identity was configured but no credential could be resolved, so no " +
			"authenticated control request was made. Authorization conclusions here rest on " +
			"unauthenticated observation alone; see the identity rows in the coverage ledger."
	case bad > 0:
		return "An identity was rejected by the target during this run. Results that depended on " +
			"it are withdrawn and marked blocked, and any finding it corroborated is reported as " +
			"suspected rather than confirmed."
	case monitored == 0:
		return "An authenticated control request was available, but no liveness canary is " +
			"configured, so a credential expiring during the run could not have been detected. " +
			"Confirmed findings here were each corroborated by a control request that succeeded " +
			"at the moment it ran."
	default:
		return "An authenticated control request was available and its identity was confirmed " +
			"live by a canary, so an anonymous response could be compared against what a " +
			"legitimate caller receives."
	}
}

// surfaceCompletenessStatement explains the limits of the denominator.
//
// It has to change with what the run actually did. Before discovery existed the
// statement could say flatly that undocumented routes were not found, because
// none ever was; saying that after a pass that found nine of them would be a
// report contradicting its own contents.
func surfaceCompletenessStatement(res engine.Result) string {
	sf := res.Surface
	if !sf.SpecDerived {
		if len(sf.Operations) == 0 {
			return "No specification was available and no other source found an operation, so no " +
				"attack surface was enumerated."
		}
		var parts []string
		if n := len(sf.AdapterDiscovered); n > 0 {
			parts = append(parts, fmt.Sprintf("%d from framework adapters", n))
		}
		if sf.HARAdded > 0 {
			parts = append(parts, fmt.Sprintf("%d from a browser recording", sf.HARAdded))
		}
		if sf.CrawlAdded > 0 {
			parts = append(parts, fmt.Sprintf("%d from crawling", sf.CrawlAdded))
		}
		if sf.BrowserAdded > 0 {
			parts = append(parts, fmt.Sprintf("%d from Sulayi's browser", sf.BrowserAdded))
		}
		incomplete := ""
		for _, c := range sf.Crawls {
			if c.Incomplete {
				incomplete = " The crawl stopped at a limit, so even that is a floor."
				break
			}
		}
		for _, r := range sf.Browsing {
			if r.Incomplete && incomplete == "" {
				incomplete = " Browsing stopped at a limit, so even that is a floor."
				break
			}
		}
		return fmt.Sprintf("No specification was available. The %d operation(s) in this ledger were "+
			"assembled from what could be observed — %s — so coverage is relative to what those "+
			"sources revealed, not to the application: a route no adapter, recording, link or "+
			"page load reveals was not found and was not tested.%s", len(sf.Operations), strings.Join(parts, ", "),
			incomplete)
	}

	ran := len(sf.DiscoveryAttempts) > 0
	if !ran {
		return "This ledger enumerates only the operations declared in the specification " +
			"Sulayi was given. Discovery of undocumented surface did not run, so " +
			"routes that exist but are not documented were not found, are not counted here, " +
			"and were not tested. Coverage is therefore relative to the specification, not to " +
			"the application."
	}

	base := fmt.Sprintf(
		"This ledger enumerates the operations the specification declared, plus %d path(s) the "+
			"application itself revealed and %d operation(s) a framework adapter found that the "+
			"specification omits. Discovered paths are counted as untested and were not tested: "+
			"nothing states what they should do, and their HTTP methods are unknown. ",
		len(sf.Discovered), len(sf.AdapterDiscovered))

	if sf.DiscoveryIncomplete {
		return base + "Discovery stopped at a budget, so even that count is a floor. Coverage " +
			"remains relative to what was found rather than to the application, and no figure " +
			"here represents how much of the application that is."
	}
	return base + "Coverage remains relative to what was found rather than to the application: " +
		"these sources reveal some undocumented surface, never all of it, and this report " +
		"offers no figure for how much was missed because there is none to offer."
}

// buildDiscovery renders the account of surface beyond the specification.
func buildDiscovery(res engine.Result) DiscoveryAccount {
	sf := res.Surface
	d := DiscoveryAccount{
		SpecificationOperations: len(sf.Operations) - len(sf.AdapterDiscovered),
		AdapterOperations:       sf.AdapterDiscovered,
		Incomplete:              sf.DiscoveryIncomplete,
		Limitations:             sf.DiscoveryLimitations,
		Requests:                sf.DiscoveryRequests,
		Bytes:                   sf.DiscoveryBytes,
	}
	for _, c := range sf.Discovered {
		d.PathCandidates = append(d.PathCandidates, PathCandidate{
			Path:    c.Path,
			Method:  c.Method,
			Sources: buildSources(c.Sources),
		})
	}
	for _, c := range sf.DiscoveryOffOrigin {
		d.OffOriginReferences = append(d.OffOriginReferences, PathCandidate{
			Reference: c.Reference,
			Sources:   buildSources(c.Sources),
		})
	}
	for _, c := range sf.DiscoveryCorroborated {
		d.Corroborated = append(d.Corroborated, Corroboration{
			OperationID: c.OperationID,
			Path:        c.Path,
			Sources:     buildSources(c.Sources),
		})
	}
	for _, a := range sf.DiscoveryAttempts {
		d.Sources = append(d.Sources, DiscoverySource{
			Kind:      string(a.Source),
			Consulted: a.Ran,
			Found:     a.Found,
			Truncated: a.Truncated,
			Problem:   a.Problem,
		})
	}
	d.Statement = discoveryStatement(d)
	return d
}

// discoveryStatement says what the discovery numbers mean, and — the part that
// matters — what they do not.
func discoveryStatement(d DiscoveryAccount) string {
	if len(d.Sources) == 0 && len(d.AdapterOperations) == 0 {
		return "Discovery of undocumented surface did not run. The operations assessed are " +
			"those the specification declared, so a route absent from it is absent from this " +
			"report as well."
	}
	base := fmt.Sprintf(
		"%d path(s) were found that no specification or adapter describes, and %d operation(s) "+
			"reported by a framework adapter were absent from the specification. Discovered "+
			"paths are recorded as untested: their HTTP methods and their intended access "+
			"control are both unknown, and a path's name is not evidence about either. ",
		len(d.PathCandidates), len(d.AdapterOperations))
	if d.Incomplete {
		return base + "Discovery stopped at a budget, so these counts are a floor. " +
			"They are not a measure of how much of the application was found: there is no " +
			"denominator for that, and this report does not invent one."
	}
	return base + "These counts are what these sources revealed. They are not a measure of how " +
		"much of the application was found: an application's total surface is unknown, which " +
		"is the reason this account exists, so no completeness figure is offered."
}

// buildSources renders provenance.
func buildSources(in []model.Source) []Source {
	out := make([]Source, 0, len(in))
	for _, s := range in {
		out = append(out, Source{
			Kind:       string(s.Kind),
			Ref:        s.Ref,
			ObservedAt: s.ObservedAt,
		})
	}
	return out
}

// nonNil ensures slices marshal as [] rather than null, so consumers need no
// null handling.
func nonNil(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// WriteJSON renders the document.
func WriteJSON(w io.Writer, doc Document) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	// Target-controlled strings are already sanitized upstream; escaping HTML
	// here is belt and braces for anything that reaches a browser.
	enc.SetEscapeHTML(true)
	return enc.Encode(doc)
}

// FindingsTable lists each finding with the ref `sulayi verify` takes, and
// says which cannot be re-run.
func FindingsTable(doc Document) string {
	if len(doc.Findings) == 0 {
		return "  no findings\n"
	}
	var b strings.Builder
	b.WriteString("\n  findings (verify one with: sulayi verify <ref>)\n")
	for _, f := range doc.Findings {
		ref := f.Ref
		if f.Recipe == nil {
			ref = "(none)      "
		}
		where := f.OperationID
		if f.IdentityID != "" {
			where += " as " + f.IdentityID
		}
		b.WriteString(fmt.Sprintf("    %s  %-10s %-8s %s — %s\n", ref, f.State, f.Severity, f.Title, where))
	}
	return b.String()
}

// Summary renders a short human-readable result for a terminal.
func Summary(doc Document) string {
	var b strings.Builder
	b.WriteString("Sulayi assessment " + doc.Run.ID + "\n")
	if v := doc.Verification; v != nil {
		b.WriteString("  verifies: " + v.Ref + " (" + v.OfFinding + ") from run " + v.OfRun + "\n")
	}
	b.WriteString("  target:   " + doc.Run.Target + "\n")
	b.WriteString("  profile:  " + doc.Run.Profile + "\n")
	surfaceFrom := doc.Surface.Source.Kind
	if !doc.Surface.SpecDerived {
		var from []string
		if doc.Surface.Sources.HAR != nil {
			from = append(from, "a browser recording")
		}
		if len(doc.Surface.Sources.Crawls) > 0 {
			from = append(from, "crawling")
		}
		if br := doc.Surface.Sources.Browser; br != nil && len(br.Actors) > 0 {
			from = append(from, "Sulayi's browser")
		}
		if len(doc.Surface.Discovery.AdapterOperations) > 0 {
			from = append(from, "framework adapters")
		}
		surfaceFrom = "no specification"
		if len(from) > 0 {
			surfaceFrom += "; found by " + strings.Join(from, ", ")
		}
	}
	if doc.Surface.SpecDerived {
		b.WriteString("  surface:  " + strconv.Itoa(doc.Surface.OperationCount) + " operations from " +
			surfaceFrom + "\n")
	} else {
		b.WriteString("  surface:  " + strconv.Itoa(doc.Surface.OperationCount) + " operations (" +
			surfaceFrom + ")\n")
	}
	for _, c := range doc.Surface.Sources.Crawls {
		line := fmt.Sprintf("  crawl:    as %s, %d page(s), %d route(s)", c.Actor, c.Pages, c.Operations)
		if c.Fallback {
			line += "; unknown paths are answered like real pages, so those answers were not counted"
		}
		if c.Incomplete {
			line += " — INCOMPLETE: a limit was reached"
		}
		b.WriteString(line + "\n")
	}
	if br := doc.Surface.Sources.Browser; br != nil {
		if br.Problem != "" {
			b.WriteString("  browser:  did not run: " + br.Problem + "\n")
		}
		for _, a := range br.Actors {
			line := fmt.Sprintf("  browser:  as %s, %d page(s), %d request(s), %d route(s)", a.Actor, a.Pages,
				a.Requests, a.Operations)
			if a.Fallback {
				line += "; unknown paths load like real pages, so those loads were not counted"
			}
			if a.Incomplete {
				line += " — INCOMPLETE: a limit was reached"
			}
			b.WriteString(line + "\n")
		}
	}
	if a := doc.Surface.Sources.Access; a.Declared+a.Corroborated+len(a.Conflicts) > 0 {
		b.WriteString(fmt.Sprintf("  access:   policy declared %d route(s), agreed with %d, conflicted with %d\n",
			a.Declared, a.Corroborated, len(a.Conflicts)))
	}
	if n := doc.Surface.Sources.NavigationInferred; n > 0 {
		b.WriteString(fmt.Sprintf("  inferred: %d route(s) reached only while signed in; findings on them stay suspected\n", n))
	}
	b.WriteString("  oracle:   " + doc.Surface.Oracle.Level + " (" + doc.Surface.Oracle.Provenance + ")\n")
	b.WriteString("\n")
	b.WriteString("  executed: " + strconv.Itoa(doc.Assurance.ExecutedChecks) + "\n")
	b.WriteString("  blocked:  " + strconv.Itoa(doc.Assurance.BlockedChecks) + "\n")
	b.WriteString("  untested: " + strconv.Itoa(doc.Assurance.UntestedSurface) + "\n")
	b.WriteString("  findings: " + strconv.Itoa(doc.Assurance.ConfirmedFindings) + " confirmed, " +
		strconv.Itoa(doc.Assurance.SuspectedFindings) + " suspected\n")
	if doc.Run.RequestLimit > 0 {
		b.WriteString("  requests: " + strconv.Itoa(doc.Run.Requests) + " of " +
			strconv.Itoa(doc.Run.RequestLimit))
		if doc.Run.CleanupRequests > 0 {
			b.WriteString(" (+" + strconv.Itoa(doc.Run.CleanupRequests) + " restoring fixtures)")
		}
		b.WriteString("\n")
	}
	if doc.Run.StoppedEarly != "" {
		b.WriteString("\n")
		b.WriteString(wrap("STOPPED EARLY: "+doc.Run.StoppedEarly+". Work that was not reached is in "+
			"the ledger as blocked, with the reason; this is not a complete assessment.", 76, "  "))
	}

	// Incomplete cleanup comes first after the counts. It is the one thing in
	// this summary that is about the target's data rather than about coverage:
	// a fixture the assessment changed and could not put back, or could not
	// show it had put back.
	if n := len(doc.CleanupIncomplete); n > 0 {
		b.WriteString("\n  CLEANUP INCOMPLETE: " + strconv.Itoa(n) + " fixture(s) may still be modified:\n")
		for _, f := range doc.CleanupIncomplete {
			wrapped := wrap(f, 74, "      ")
			b.WriteString("    - " + strings.TrimLeft(wrapped, " "))
		}
		b.WriteString(wrap("Check each of these and restore it by hand. Restoration is attempted "+
			"after every cross-owner write, including after a cancelled run, but it is not "+
			"guaranteed.", 76, "  "))
	}

	// Ownership is stated in the terminal, not only in the JSON.
	//
	// A cross-owner finding is the most quotable thing this tool produces, and
	// the extent behind it is the least visible: one boundary, on one resource,
	// between one pair of identities. An operator who sees "2 confirmed" and
	// never sees how narrow the test was will generalise it, and the report will
	// have let them.
	if o := doc.Ownership; o.BoundariesVerified+o.BoundariesBlocked+o.BoundariesUntested > 0 {
		b.WriteString("\n")
		b.WriteString("  ownership boundaries checked: " + strconv.Itoa(o.BoundariesVerified))
		if o.BoundariesBlocked > 0 {
			b.WriteString(", blocked " + strconv.Itoa(o.BoundariesBlocked))
		}
		if o.BoundariesUntested > 0 {
			b.WriteString(", untested " + strconv.Itoa(o.BoundariesUntested))
		}
		b.WriteString("\n")
		for _, t := range o.Tested {
			b.WriteString("    - " + t + "\n")
		}
		b.WriteString(wrap(o.Statement, 76, "  "))
	}

	// Records the run created are stated in the terminal: they are changes to
	// the target, and one not removed is also listed under cleanup above.
	if n := len(doc.Records); n > 0 {
		var created, removed int
		for _, r := range doc.Records {
			if r.Created {
				created++
			}
			if r.Removed {
				removed++
			}
		}
		b.WriteString("\n  records created through the application's API: " + strconv.Itoa(created) +
			" of " + strconv.Itoa(n) + " declared, " + strconv.Itoa(removed) + " removed and verified gone\n")
	}

	// External engine results are stated in the terminal too.
	//
	// They are neither confirmed nor suspected — an imported alert is observed
	// — so without this an operator whose Nuclei reported twelve criticals
	// reads "findings: 0 confirmed, 0 suspected" and concludes the engine found
	// nothing. The count is deliberately not folded into the findings line:
	// these are another tool's claims, and merging them would be exactly the
	// promotion this project refuses to do.
	// Anything that failed is stated in the summary.
	//
	// Component failures are already printed to stderr as they happen, which is
	// not the same thing: by the time a run finishes, that line has scrolled
	// past, and the summary is what an operator reads and pastes into a ticket.
	// A tool that failed did not assess what it was there to assess, so a
	// summary that omits it is a summary that reads cleaner than the run was.
	if n := len(doc.ToolFailures); n > 0 {
		b.WriteString("\n")
		noun := "components"
		if n == 1 {
			noun = "component"
		}
		// "did not complete" rather than "failed": an engine Sulayi blocks
		// because it would bypass scope enforcement did not fail, and calling it
		// a failure would invite somebody to "fix" it by weakening the control.
		// Either way the work was not done, which is what the heading says.
		b.WriteString("  COVERAGE REDUCED: " + strconv.Itoa(n) + " " + noun +
			" did not run or did not complete:\n")
		for _, f := range doc.ToolFailures {
			// wrap() repeats its indent on every line, so the bullet is written
			// once and the continuation is indented to line up under it.
			wrapped := wrap(f, 74, "      ")
			b.WriteString("    - " + strings.TrimLeft(wrapped, " "))
		}
		b.WriteString(wrap("Whatever each of these would have assessed was not assessed. This "+
			"is not a clean result for that work.", 76, "  "))
	}

	// An identity that is unusable or that the target rejected is stated in the
	// terminal.
	//
	// This was found by the product validation gate, running against a real
	// application with a deliberately expired token. The JSON report was
	// entirely correct — liveness "bad", the canary's exact status, and a
	// statement that dependent results had been withdrawn — and the terminal
	// said nothing at all. The run printed the same counts as a healthy one and
	// exited zero, so an operator reading their console saw a clean assessment
	// of an application that had in fact refused every credential.
	//
	// That is a false-assurance path in this tool's own output, which is the
	// exact failure it exists to prevent elsewhere.
	for _, id := range doc.Identities {
		switch {
		case !id.Usable:
			b.WriteString("\n  identity " + id.ID + ": UNUSABLE — " + id.Problem + "\n")
		case id.Liveness == "bad":
			b.WriteString("\n  identity " + id.ID + ": REJECTED BY THE TARGET — " + id.Problem +
				"\n")
		case id.LivenessMonitored && id.Liveness != "good":
			b.WriteString("\n  identity " + id.ID + ": liveness " + id.Liveness + "\n")
		default:
			continue
		}
		b.WriteString(wrap("Work that depended on this identity is blocked rather than passed, "+
			"and any finding it would have corroborated is reported as suspected rather than "+
			"confirmed. This run is not a clean result for that work.", 76, "  "))
	}

	// Discovered surface is stated in the terminal, not only in the JSON.
	//
	// An operator who sees "untested: 14" needs to know that thirteen of those
	// are paths the application revealed and the specification never mentioned.
	// Without this line the number simply grows, and a number that grows for
	// unexplained reasons gets ignored.
	if d := doc.Surface.Discovery; len(d.PathCandidates) > 0 || len(d.AdapterOperations) > 0 ||
		len(d.OffOriginReferences) > 0 {
		b.WriteString("\n")
		b.WriteString("  declared operations:  " + strconv.Itoa(d.SpecificationOperations) + "\n")
		if n := len(d.AdapterOperations); n > 0 {
			b.WriteString("  adapter-only:         " + strconv.Itoa(n) + " (assessed: method and " +
				"expectation both come from the adapter)\n")
		}
		if n := len(d.PathCandidates); n > 0 {
			b.WriteString("  discovered paths:     " + strconv.Itoa(n) +
				" (untested: no method, no stated expectation)\n")
		}
		if n := len(d.OffOriginReferences); n > 0 {
			b.WriteString("  off-origin refs:      " + strconv.Itoa(n) + " (recorded, not contacted)\n")
		}
		if d.Incomplete {
			b.WriteString("  discovery:            incomplete — a budget was reached, so these " +
				"counts are a floor\n")
		}
	}

	var ran []EngineRun
	for _, r := range doc.Engines.Runs {
		// An engine nobody enabled is not a result. Listing it would pad the
		// summary with work that was never planned.
		if r.Status != string(scanner.StatusSkipped) {
			ran = append(ran, r)
		}
	}
	if len(ran) > 0 {
		b.WriteString("\n")
		for _, r := range ran {
			line := "  engine " + r.Engine + ": " + r.Status
			if r.Version != "" {
				line += " (" + r.Version + ")"
			}
			switch {
			case r.Status == string(scanner.StatusBlocked):
				// The detail already names what was lost.
			case r.Observations == 1:
				line += ", 1 observation"
			default:
				line += ", " + strconv.Itoa(r.Observations) + " observations"
			}
			b.WriteString(line + "\n")
		}
		if n := observedCount(doc.Findings); n > 0 {
			sentence := strconv.Itoa(n) + " external results are recorded as observed. They are " +
				"another tool's claims, unverified by Sulayi, and are not counted as " +
				"confirmed or suspected findings."
			if n == 1 {
				sentence = "1 external result is recorded as observed. It is another tool's " +
					"claim, unverified by Sulayi, and is not counted as a confirmed " +
					"or suspected finding."
			}
			b.WriteString(wrap(sentence, 76, "  "))
		}
	}

	b.WriteString("\n")
	b.WriteString(wrap(doc.Assurance.Statement, 76, "  "))
	return b.String()
}

// observedCount counts findings imported from an external engine.
func observedCount(findings []Finding) int {
	n := 0
	for _, f := range findings {
		if f.State == string(model.StateObserved) {
			n++
		}
	}
	return n
}

// wrap breaks text to a display width for terminal output.
//
// Widths are counted in runes, not bytes: the assurance statement contains
// em-dashes, and byte arithmetic would wrap it short.
func wrap(s string, width int, indent string) string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return ""
	}
	var b strings.Builder
	line := indent
	lineWidth := utf8.RuneCountInString(indent)
	indentWidth := lineWidth
	for _, w := range words {
		wordWidth := utf8.RuneCountInString(w)
		if lineWidth+wordWidth+1 > width && lineWidth > indentWidth {
			b.WriteString(line + "\n")
			line, lineWidth = indent, indentWidth
		}
		if lineWidth > indentWidth {
			line += " "
			lineWidth++
		}
		line += w
		lineWidth += wordWidth
	}
	b.WriteString(line + "\n")
	return b.String()
}

// Interval is a period in which an identity's results cannot be trusted.
// Until is empty while the identity is still invalid.
type Interval struct {
	After    string `json:"after,omitempty"`
	FirstBad string `json:"firstBad"`
	Until    string `json:"until,omitempty"`
}

func intervals(ws []identity.Window) []Interval {
	out := make([]Interval, 0, len(ws))
	for _, w := range ws {
		out = append(out, Interval{After: timeOrEmpty(w.From), FirstBad: timeOrEmpty(w.FirstBad), Until: timeOrEmpty(w.To)})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// SurfaceSources accounts for every source of surface beyond a specification.
type SurfaceSources struct {
	HAR    *HARAccount    `json:"har,omitempty"`
	Crawls []CrawlAccount `json:"crawls,omitempty"`
	// Browser is what Sulayi's headless browser did, when it was enabled.
	Browser *BrowserAccount `json:"browser,omitempty"`
	// NavigationInferred counts routes reached by link only while signed in
	// and given an inferred expectation; findings against them stay suspected.
	NavigationInferred int           `json:"navigationInferred"`
	Access             AccessAccount `json:"access"`
}

// HARAccount is what a browser recording contributed. Nothing in it was
// replayed or stored; only methods and paths were read.
type HARAccount struct {
	Entries      int  `json:"entries"`
	Operations   int  `json:"operations"`
	Added        int  `json:"added"`
	Corroborated int  `json:"corroborated"`
	OffOrigin    int  `json:"offOrigin"`
	Assets       int  `json:"assets"`
	TokenBearing int  `json:"tokenBearing"`
	Skipped      int  `json:"skipped"`
	Truncated    bool `json:"truncated"`
}

// CrawlAccount is one crawl, as one actor.
type CrawlAccount struct {
	Actor       string   `json:"actor"`
	Pages       int      `json:"pages"`
	Operations  int      `json:"operations"`
	OffOrigin   int      `json:"offOrigin"`
	Skipped     int      `json:"skipped"`
	Forms       int      `json:"forms"`
	Fallback    bool     `json:"fallbackDetected"`
	Incomplete  bool     `json:"incomplete"`
	Limitations []string `json:"limitations,omitempty"`
}

// BrowserAccount is what Sulayi's browser did, as every actor.
type BrowserAccount struct {
	// Problem explains a browser that was enabled and could not run.
	Problem string          `json:"problem,omitempty"`
	Actors  []BrowseAccount `json:"actors,omitempty"`
}

// BrowseAccount is one actor's browsing.
type BrowseAccount struct {
	Actor       string   `json:"actor"`
	Pages       int      `json:"pages"`
	Loaded      int      `json:"loaded"`
	Failed      int      `json:"failed"`
	Requests    int      `json:"requests"`
	Operations  int      `json:"operations"`
	OffOrigin   int      `json:"offOrigin"`
	Skipped     int      `json:"skipped"`
	Forms       int      `json:"forms"`
	Fallback    bool     `json:"fallbackDetected"`
	Incomplete  bool     `json:"incomplete"`
	Limitations []string `json:"limitations,omitempty"`
}

// AccessAccount is what the declared access policy did.
type AccessAccount struct {
	Declared     int      `json:"declared"`
	Corroborated int      `json:"corroborated"`
	Conflicts    []string `json:"conflicts,omitempty"`
}

func surfaceSources(sf engine.Surface) SurfaceSources {
	out := SurfaceSources{NavigationInferred: sf.NavigationInferred}
	if h := sf.HAR; h != nil {
		out.HAR = &HARAccount{
			Entries: h.Entries, Operations: len(h.Operations), Added: sf.HARAdded,
			Corroborated: sf.HARCorroborated, OffOrigin: h.OffOrigin, Assets: h.Assets,
			TokenBearing: h.Sensitive, Skipped: h.Skipped, Truncated: h.Truncated,
		}
	}
	for _, c := range sf.Crawls {
		out.Crawls = append(out.Crawls, CrawlAccount{
			Actor: c.Actor, Pages: c.Pages, Operations: len(c.Operations), OffOrigin: c.OffOrigin,
			Skipped: c.Skipped, Forms: c.Forms, Fallback: c.Fallback, Incomplete: c.Incomplete,
			Limitations: c.Limitations,
		})
	}
	if sf.BrowserProblem != "" || len(sf.Browsing) > 0 {
		out.Browser = &BrowserAccount{Problem: sf.BrowserProblem}
		for _, r := range sf.Browsing {
			out.Browser.Actors = append(out.Browser.Actors, BrowseAccount{
				Actor: r.Actor, Pages: r.Pages, Loaded: r.Loaded, Failed: r.Failed, Requests: r.Requests,
				Operations: len(r.Operations),
				OffOrigin:  r.OffOrigin, Skipped: r.Skipped, Forms: r.Forms, Fallback: r.Fallback,
				Incomplete: r.Incomplete, Limitations: r.Limitations,
			})
		}
	}
	out.Access = AccessAccount{Declared: sf.Access.Declared, Corroborated: sf.Access.Corroborated}
	for _, c := range sf.Access.Conflicts {
		out.Access.Conflicts = append(out.Access.Conflicts, c.Detail)
	}
	return out
}
