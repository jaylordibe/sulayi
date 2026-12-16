// Package model contains the framework-neutral, normalized application-security
// model.
//
// Two rules govern this package, both enforced by review:
//
//   - It imports nothing outside the standard library.
//   - It carries no struct tags. The model is not the wire format. Package
//     report owns the versioned output DTOs and the mapping onto them, so that
//     renaming a field here is never a breaking change to published output.
//
// Concrete types are preferred to interfaces; polymorphism is introduced only
// where a second implementation actually exists (ADR-0009).
package model

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Provenance records how a fact or expectation was obtained. It never upgrades
// itself: an inferred expectation that is contradicted becomes a rejected
// hypothesis, not a finding.
type Provenance string

const (
	// ProvenanceDeclared means the operator or the application stated it.
	ProvenanceDeclared Provenance = "declared"
	// ProvenanceInferred means analysis derived it. This is a hypothesis.
	ProvenanceInferred Provenance = "inferred"
	// ProvenanceObserved means it was seen at runtime.
	ProvenanceObserved Provenance = "observed"
	// ProvenanceVerified means it was deterministically confirmed.
	ProvenanceVerified Provenance = "verified"
)

// Valid reports whether p is a known provenance value.
func (p Provenance) Valid() bool {
	switch p {
	case ProvenanceDeclared, ProvenanceInferred, ProvenanceObserved, ProvenanceVerified:
		return true
	}
	return false
}

// SourceKind identifies the class of artefact a fact came from.
type SourceKind string

const (
	SourceOpenAPIFile SourceKind = "openapi-file"
	SourceOpenAPIURL  SourceKind = "openapi-url"
	SourceConfig      SourceKind = "config"
	SourceRuntime     SourceKind = "runtime"
	SourceAdapter     SourceKind = "adapter"

	// The discovery sources. Each names an artefact the application itself
	// served, so that a path found outside the specification can always answer
	// "where did this come from?" — which is the difference between an
	// accounted-for gap and a guess.
	SourceLinkHeader SourceKind = "link-header"
	SourceRobotsTxt  SourceKind = "robots-txt"
	SourceHTML       SourceKind = "html"
	SourceJavaScript SourceKind = "javascript"
	SourceWellKnown  SourceKind = "well-known"

	// Surface sources that need no specification.
	SourceHAR   SourceKind = "har"
	SourceCrawl SourceKind = "crawl"
	// SourceBrowser is a request Sulayi's own browser saw a page make, or a
	// form in a page it rendered.
	SourceBrowser      SourceKind = "browser"
	SourceAccessPolicy SourceKind = "access-policy"
)

// Expectation schemes record where an operation's authentication expectation
// came from, in the scheme name of its SecurityRequirement.
const (
	// SchemeAccessPolicy is an expectation the operator declared in
	// sulayi.yaml's access policy. Like a specification's, it is a statement of
	// what should happen, and a finding against it can be confirmed — by the
	// same verification as any other.
	SchemeAccessPolicy = "access-policy"
	// SchemePrefixAdapter marks an expectation a framework adapter inferred
	// from source code.
	SchemePrefixAdapter = "adapter:"
	// SchemeAuthenticatedNavigation marks an expectation inferred from a route
	// being reachable by link only while signed in.
	SchemeAuthenticatedNavigation = "inferred:authenticated-navigation"
)

// Source records where a single fact came from, so a report can explain why
// Sulayi believes something.
type Source struct {
	Kind SourceKind
	// Ref is a path or URL. It is redacted before it is stored.
	Ref        string
	ObservedAt time.Time
}

// Profile is an assessment safety profile. Profiles are strictly ordered and
// never escalate implicitly (threat model T-12).
type Profile string

const (
	// ProfileSafe permits reconnaissance and read-only checks: no request that
	// is, or is configured as, state-changing.
	ProfileSafe Profile = "safe"
	// ProfileStandard additionally permits state-changing requests whose exact
	// target is a fixture the operator registered as disposable. It is the
	// default. Which requests qualify is decided by the HTTP client from the
	// request itself, never by a check's own description of what it is sending.
	ProfileStandard Profile = "standard"
	// ProfileAggressive permits state-changing and disruptive tests against any
	// in-scope target. It requires the target to be declared disposable and an
	// explicit confirmation naming it.
	ProfileAggressive Profile = "aggressive"
)

// LegacyProfiles maps the profile names used before Sulayi to their
// replacements. They are recognised only to be refused with a migration
// message: accepting them silently would change what a run is permitted to do
// without the operator noticing.
var LegacyProfiles = map[string]Profile{
	"discovery":    ProfileSafe,
	"verification": ProfileSafe,
	"intrusive":    ProfileAggressive,
}

func (p Profile) rank() (int, bool) {
	switch p {
	case ProfileSafe:
		return 1, true
	case ProfileStandard:
		return 2, true
	case ProfileAggressive:
		return 3, true
	}
	return 0, false
}

// Valid reports whether p is a known profile.
func (p Profile) Valid() bool {
	_, ok := p.rank()
	return ok
}

// Permits reports whether effective profile p allows work requiring `required`.
// An unknown profile on either side permits nothing, so malformed input fails
// closed rather than open.
func (p Profile) Permits(required Profile) bool {
	have, okHave := p.rank()
	need, okNeed := required.rank()
	if !okHave || !okNeed {
		return false
	}
	return have >= need
}

// SafeMethods are HTTP methods defined as neither state-changing nor
// destructive. Everything else is treated as potentially state-changing.
func SafeMethods() []string { return []string{"GET", "HEAD", "OPTIONS"} }

// IsSafeMethod reports whether an HTTP method is read-only by definition.
func IsSafeMethod(method string) bool {
	switch strings.ToUpper(strings.TrimSpace(method)) {
	case "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

// RequiredProfileForMethod computes the safety profile required to exercise an
// HTTP method.
//
// This is deliberately a property of the (check, operation) pair rather than of
// the check alone. A check that iterates every operation in a specification
// would otherwise send an unauthenticated DELETE under the safe profile —
// and if the endpoint really is missing authentication, which is exactly what
// is being hunted, it would destroy data while proving it.
func RequiredProfileForMethod(method string) Profile {
	if IsSafeMethod(method) {
		return ProfileSafe
	}
	return ProfileAggressive
}

// GateProfile decides whether work requiring `required` may run under the
// effective profile, and if not, why. Centralised so that the gate cannot be
// implemented twice with different semantics.
func GateProfile(effective, required Profile) (bool, BlockedCause) {
	if !effective.Valid() || !required.Valid() {
		return false, CauseSafetyPolicy
	}
	if effective.Permits(required) {
		return true, CauseNone
	}
	return false, CauseSafetyPolicy
}

// Outcome is the classification of an observed response into an access-control
// result. Indeterminate is first-class and is never silently a pass (ADR-0004).
type Outcome string

const (
	OutcomeAllowed       Outcome = "allowed"
	OutcomeDenied        Outcome = "denied"
	OutcomeNotFound      Outcome = "not_found"
	OutcomeError         Outcome = "error"
	OutcomeRateLimited   Outcome = "rate_limited"
	OutcomeIndeterminate Outcome = "indeterminate"
)

// Valid reports whether o is a known outcome.
func (o Outcome) Valid() bool {
	switch o {
	case OutcomeAllowed, OutcomeDenied, OutcomeNotFound, OutcomeError,
		OutcomeRateLimited, OutcomeIndeterminate:
		return true
	}
	return false
}

// Parameter is a single input to an operation.
type Parameter struct {
	Name     string
	In       string // path, query, header, cookie, body
	Required bool
	// Schema is the parameter's declared type, when a source declared one.
	// nil means unknown, never "any value is valid".
	Schema *Schema
	// Observed is the value a front end was seen sending in this path
	// parameter, set only by the observer that templated it out of an
	// observed path (ADR-0029). A specification's example is never here.
	Observed string
}

// Schema is the subset of JSON Schema Sulayi reads from a specification: enough
// to build a valid request and to know which properties a client may not set.
// It is deliberately not a JSON Schema engine — validation keywords Sulayi
// never acts on are not kept.
//
// A Schema graph is acyclic: a reference cycle, or nesting past the parser's
// depth limit, ends in a node with Truncated set. Shared sub-schemas may be the
// same pointer, so a walker must bound its own depth and never mutate a node.
type Schema struct {
	// Type is object, array, string, integer, number or boolean; empty when the
	// document did not say.
	Type   string
	Format string
	// Enum holds the permitted values as decoded JSON (string, json.Number,
	// bool or nil).
	Enum       []any
	Required   []string
	Properties map[string]*Schema
	Items      *Schema
	Minimum    *float64
	Maximum    *float64
	MinLength  *int
	MaxLength  *int
	Pattern    string
	Nullable   bool
	// ReadOnly is a property the server sets and a client must not; WriteOnly
	// one a client sends and the server must not return.
	ReadOnly  bool
	WriteOnly bool
	// Example and Default are decoded JSON, when the document gave one.
	Example any
	Default any
	// Truncated marks where a reference cycle or the depth limit cut the
	// schema short: what lies beyond is unknown.
	Truncated bool
}

// Body is an operation's declared request body.
type Body struct {
	Required bool
	// Content maps a lower-case media type to its schema, which may be nil when
	// the media type was declared without one.
	Content map[string]*Schema
	// Observed marks a shape read from a request a front end made: names and
	// types, nothing required. It says what was once sent, not what the
	// operation needs, and is never a schema to synthesize from (ADR-0029).
	Observed bool
}

// SecurityScheme is one entry of a specification's security schemes: how a
// declared requirement is satisfied.
type SecurityScheme struct {
	// Type is apiKey, http, oauth2, openIdConnect or mutualTLS.
	Type string
	// Scheme is the HTTP authentication scheme, e.g. bearer or basic.
	Scheme       string
	BearerFormat string
	// In and Name locate an API key: header, query or cookie, and its name.
	In   string
	Name string
}

// SecurityRequirement is one declared authentication requirement. Schemes are
// ANDed together; a list of requirements is ORed.
//
// An empty Schemes slice is meaningful: in OpenAPI, an empty requirement object
// inside the list means authentication is OPTIONAL for that operation.
type SecurityRequirement struct {
	Schemes []string
}

// Operation is one callable unit of attack surface.
type Operation struct {
	ID           string
	Method       string
	PathTemplate string
	BaseURL      string
	Parameters   []Parameter
	// Body is the declared request body, nil when no source declared one.
	Body *Body
	// Security holds declared security requirements.
	//
	// nil          — the specification said nothing (unstated).
	// []           — explicitly declared public (security: []).
	// [{}, {...}]  — contains an empty member, so authentication is optional.
	Security   []SecurityRequirement
	Deprecated bool
	Summary    string
	Sources    []Source
}

// DeclaresAuthRequired reports whether the operation's own specification states
// that authentication is required.
//
// It returns false when the specification is silent (nil), when the operation is
// explicitly public (empty list), and when any member is empty — because an
// empty member makes authentication optional, so an unauthenticated success is
// correct behaviour rather than a vulnerability.
func (o Operation) DeclaresAuthRequired() bool {
	if len(o.Security) == 0 {
		return false
	}
	for _, req := range o.Security {
		if len(req.Schemes) == 0 {
			// Optional authentication. Not a requirement.
			return false
		}
	}
	return true
}

// DeclaresPublic reports whether the specification explicitly declared the
// operation as requiring no authentication.
// HasScheme reports whether any of the operation's security requirements
// names scheme.
func (o Operation) HasScheme(scheme string) bool {
	for _, req := range o.Security {
		for _, s := range req.Schemes {
			if s == scheme {
				return true
			}
		}
	}
	return false
}

// InferredExpectation reports whether the operation's expectation was inferred
// rather than declared — by a framework adapter reading source, or from
// navigation — and describes where it came from. A finding against an inferred
// expectation is never confirmed: the inference may be wrong, and nobody
// stated it.
func (o Operation) InferredExpectation() (bool, string) {
	for _, req := range o.Security {
		for _, s := range req.Schemes {
			switch {
			case strings.HasPrefix(s, SchemePrefixAdapter):
				return true, "the expectation was inferred by framework adapter " +
					strings.TrimPrefix(s, SchemePrefixAdapter) + " from source code"
			case s == SchemeAuthenticatedNavigation:
				return true, "the expectation was inferred because the route was reached by link only " +
					"while signed in"
			}
		}
	}
	return false, ""
}

func (o Operation) DeclaresPublic() bool {
	return o.Security != nil && len(o.Security) == 0
}

// AbsolutePath returns the path as the application actually serves it.
//
// PathTemplate is relative to the specification's server URL, because that is
// how OpenAPI defines it: a document with `servers: [{url: "https://x/api"}]`
// and a path of `/orders` describes the route `/api/orders`. Request
// construction has always been correct, because it joins BaseURL and
// PathTemplate.
//
// Identity was not. Operation.ID is built from PathTemplate, so the same route
// has one identifier when it comes from a specification (`GET /orders`) and a
// different one when it comes from a framework adapter or a discovered path,
// both of which necessarily speak in application-absolute paths
// (`GET /api/orders`). Any source that does not read the specification cannot
// know the server prefix to strip, so matching has to happen here instead.
func (o Operation) AbsolutePath() string {
	if o.BaseURL == "" {
		return o.PathTemplate
	}
	u, err := url.Parse(o.BaseURL)
	if err != nil {
		return o.PathTemplate
	}
	prefix := strings.TrimRight(u.Path, "/")
	if prefix == "" || prefix == "/" {
		return o.PathTemplate
	}
	return prefix + o.PathTemplate
}

// MatchesID reports whether an operator-supplied identifier names this operation.
//
// It accepts both spellings, and that is not laxity — it is the only honest
// answer to a genuine ambiguity the operator did not create.
//
// An operation has two true paths. OpenAPI defines the template relative to the
// document's server URL, so a document with `servers: [{url: "https://x/api"}]`
// spells a route `/orders`; the application serves it at `/api/orders`, which is
// what the framework's route list, the browser and the access log all say. An
// operator writing `assessment.excludeOperations` reads the second and has no
// reason to suspect the first exists.
//
// Matching only the specification's spelling made that a silent no-match, and
// for an exclusion list a silent no-match means an operation the operator
// explicitly forbade is exercised anyway. A safety control that fails open
// because of a spelling neither spelling is wrong in is not a safety control.
func (o Operation) MatchesID(candidate string) bool {
	candidate = strings.TrimSpace(candidate)
	if candidate == "" {
		return false
	}
	if candidate == o.ID {
		return true
	}
	if abs := o.AbsolutePath(); abs != o.PathTemplate && candidate == OperationID(o.Method, abs) {
		return true
	}
	// A candidate naming a concrete path matches the template it fits: an
	// operator who excluded "DELETE /api/orders/17", as an earlier run named
	// an observed route, still excludes it once observed ids are templated
	// (ADR-0029). Matching more widely only ever excludes more.
	method, path, ok := strings.Cut(candidate, " ")
	if !ok || !strings.EqualFold(method, o.Method) || strings.ContainsAny(path, "{}") {
		return false
	}
	path = strings.TrimSpace(path)
	return PathMatchesTemplate(o.PathTemplate, path) || PathMatchesTemplate(o.AbsolutePath(), path)
}

// PathMatchesTemplate reports whether a concrete path fits an OpenAPI path
// template.
//
// A "{param}" placeholder matches exactly one non-empty segment. It does not
// match across "/", because "/users/{id}" and "/users/42/orders" are different
// operations and treating the second as the first would hide a real route.
func PathMatchesTemplate(template, path string) bool {
	t := strings.Split(strings.Trim(template, "/"), "/")
	p := strings.Split(strings.Trim(path, "/"), "/")
	if len(t) != len(p) {
		return false
	}
	for i := range t {
		seg := t[i]
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") {
			if p[i] == "" {
				return false
			}
			continue
		}
		if seg != p[i] {
			return false
		}
	}
	return true
}

// IsStateChanging reports whether exercising op can change state: its method
// is not read-only, or the operator has named it as state-changing whatever
// its method.
func (o Operation) IsStateChanging(stateChangingIDs []string) bool {
	return !IsSafeMethod(o.Method) || o.MatchesAnyID(stateChangingIDs)
}

// MatchesAnyID reports whether any operator-supplied identifier names this
// operation.
func (o Operation) MatchesAnyID(candidates []string) bool {
	for _, c := range candidates {
		if o.MatchesID(c) {
			return true
		}
	}
	return false
}

// RequiredPathParams returns the names of path parameters that must be given a
// value before the operation can be exercised meaningfully.
//
// An operation with unfilled required path parameters cannot be tested: probing
// /users/{id} with a literal "{id}" or an invented identifier exercises a
// resource that does not exist, and the resulting 404 says nothing about
// authorization.
func (o Operation) RequiredPathParams() []string {
	var out []string
	for _, p := range o.Parameters {
		if strings.EqualFold(p.In, "path") {
			out = append(out, p.Name)
		}
	}
	sort.Strings(out)
	return out
}

// PathCandidate is a path the application revealed that no specification or
// adapter describes.
//
// It is deliberately not an Operation, and that distinction is the whole point.
// An Operation is a callable unit with a method: something that can be
// requested, and therefore something a check can be planned against. A
// PathCandidate is a string the application emitted. Finding "/api/admin/users"
// in a JavaScript bundle establishes that the literal exists in code the target
// served — not that the route exists, not that it answers GET, not that it
// requires authentication, and not that its name means anything at all.
//
// Forcing one into the Operation model would require inventing an HTTP method,
// and an invented method produces an invented request, an invented response and
// an invented conclusion. So the model gains a smaller type instead: a path,
// optionally a method when a source genuinely knew one, and the provenance that
// says who said so.
type PathCandidate struct {
	// Path is the normalized path. It never carries a query string, a fragment
	// or an authority: a discovered URL may embed a session token or a signed
	// parameter, and structural information is all this type is for.
	Path string
	// Method is the HTTP method, when a source established one. Empty means
	// unknown, and unknown is never filled in with a guess.
	Method string
	// Sources are every artefact that revealed this path, in a stable order.
	// The same path found by three sources is one candidate with three sources,
	// never three candidates.
	Sources []Source
	// OffOrigin marks a reference to somewhere outside the target's own origin.
	// It is recorded because "the application talks to this" is useful context,
	// and it is never fetched.
	OffOrigin bool
	// Reference is the off-origin URL, with its query removed. Empty for
	// same-origin candidates, whose Path already says everything retained.
	Reference string
}

// ID renders a stable identifier for a candidate.
//
// A path whose method is unknown is identified as a path, so that it can never
// be mistaken for, or collide with, an operation identifier.
func (c PathCandidate) ID() string {
	if c.Method == "" {
		return "path " + c.Path
	}
	return OperationID(c.Method, c.Path)
}

// SortPathCandidates orders candidates deterministically.
func SortPathCandidates(cs []PathCandidate) {
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].Path != cs[j].Path {
			return cs[i].Path < cs[j].Path
		}
		return cs[i].Method < cs[j].Method
	})
}

// Identity is an actor Sulayi may act as. Identities are never invented; they
// come from configuration only.
type Identity struct {
	ID string
	// Anonymous marks the identity that presents no credentials.
	Anonymous bool
	// Description is operator-supplied.
	Description string
}

// AnonymousIdentity is the always-available identity that presents no
// credentials. It needs no configuration and no secrets.
func AnonymousIdentity() Identity {
	return Identity{ID: "anonymous", Anonymous: true, Description: "no credentials presented"}
}

// Severity states how damaging a finding would be if real. Independent of
// Confidence (ADR-0006).
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
	// SeverityUnassessed means Sulayi has not judged how damaging
	// this would be.
	//
	// It exists for findings imported from an external engine. Such a finding
	// arrives with the engine's own severity, and rewriting that into this
	// scale would be inventing an assessment nobody made: a scanner's "critical"
	// is a statement about a template's category, not about this application's
	// exposure. So the engine's value is preserved verbatim in ExternalSource
	// and this field says, truthfully, that Sulayi has not formed a view.
	//
	// It deliberately has no rank, so it can never satisfy a policy threshold.
	// An unverified external alert must not fail somebody's build on its own.
	SeverityUnassessed Severity = "unassessed"
)

// severityRank orders severities so a policy threshold can be compared.
func (s Severity) severityRank() (int, bool) {
	switch s {
	case SeverityInfo:
		return 1, true
	case SeverityLow:
		return 2, true
	case SeverityMedium:
		return 3, true
	case SeverityHigh:
		return 4, true
	case SeverityCritical:
		return 5, true
	}
	return 0, false
}

// AtLeast reports whether s is at least as severe as threshold. An unknown value
// on either side reports false, so a malformed threshold cannot fail a build for
// the wrong reason.
func (s Severity) AtLeast(threshold Severity) bool {
	have, okHave := s.severityRank()
	need, okNeed := threshold.severityRank()
	if !okHave || !okNeed {
		return false
	}
	return have >= need
}

// Valid reports whether s is a known severity.
func (s Severity) Valid() bool {
	switch s {
	case SeverityInfo, SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical,
		SeverityUnassessed:
		return true
	}
	return false
}

// Confidence states how certain we are that a finding is real. It is a function
// of evidence quality and verification state only — never of a model's
// confidence language, and never of how many tools agreed (ADR-0006).
type Confidence string

const (
	ConfidenceLow    Confidence = "low"
	ConfidenceMedium Confidence = "medium"
	ConfidenceHigh   Confidence = "high"
)

// Valid reports whether c is a known confidence.
func (c Confidence) Valid() bool {
	switch c {
	case ConfidenceLow, ConfidenceMedium, ConfidenceHigh:
		return true
	}
	return false
}

// FindingState is the lifecycle state of a finding within a single assessment.
// REMEDIATED and VERIFIED_FIXED are deliberately absent: they are conclusions
// from comparing two assessments, not states within one (ADR-0006).
type FindingState string

const (
	StateObserved  FindingState = "observed"
	StateSuspected FindingState = "suspected"
	StateConfirmed FindingState = "confirmed"
	StateRejected  FindingState = "rejected"
	StateBlocked   FindingState = "blocked"
)

// Valid reports whether s is a known finding state.
func (s FindingState) Valid() bool {
	switch s {
	case StateObserved, StateSuspected, StateConfirmed, StateRejected, StateBlocked:
		return true
	}
	return false
}

// VerificationRecord describes what was done to test a hypothesis, including
// which corroborating evidence sources were wanted but unavailable.
type VerificationRecord struct {
	Strategy string
	// Steps records each verification step and its result, so a reviewer can
	// audit why a confidence level was assigned.
	Steps []VerificationStep
	// Performed is false when verification was blocked entirely.
	Performed bool
	Result    string
	// Unavailable names evidence sources that were wanted but not obtainable.
	// Their absence caps confidence; it never silently raises it.
	Unavailable []string
}

// VerificationStep is one discriminator applied while verifying a hypothesis.
type VerificationStep struct {
	Name string
	// Passed is true when the step supported the hypothesis.
	Passed bool
	Detail string
}

// Finding is a difference between an expectation and an observed outcome.
type Finding struct {
	ID          string
	CheckID     string
	Title       string
	State       FindingState
	Severity    Severity
	Confidence  Confidence
	CWE         []string
	OWASP       []string
	OperationID string
	IdentityID  string
	// Parameter is the input a finding is about, as "<location> parameter
	// <name>", for a check that tests inputs one at a time. Empty otherwise.
	Parameter string
	// External records the engine an imported observation came from, and that
	// engine's own verdict, verbatim.
	//
	// It is a pointer so that a native finding carries nothing: the absence of
	// this field is what distinguishes something Sulayi established itself from
	// something another tool reported.
	// InBaseline marks a finding an earlier, accepted run already reported.
	InBaseline bool
	// Related names other findings, from another source, about the same
	// location and weakness. Agreement is not verification: a related finding
	// changes no state, severity or confidence; it tells a reader where to look
	// once instead of twice.
	Related  []string
	External *ExternalSource
	// ResourceID names the resource fixture a cross-owner finding is about, and
	// OwnerIdentityID the identity that owns it. Both are empty for findings
	// that are not about a specific resource.
	ResourceID      string
	OwnerIdentityID string
	Expected        string
	Actual          string
	// EvidenceRefs reference stored evidence rather than embedding copies.
	EvidenceRefs []string
	Verification VerificationRecord
	Remediation  string
	Reproduction []string
	// Recipe is what `sulayi verify` needs to re-run this finding, and nothing
	// else. Nil for an imported observation, which Sulayi cannot re-run.
	Recipe *Recipe
}

// Recipe identifies the unit of work that produced a finding (ADR-0024): the
// check, the operation exactly as it was assessed, and who and what was
// involved, by id. It carries no credential, no evidence and no response: a
// re-run takes its credentials from the configuration in force when it runs.
type Recipe struct {
	CheckID   string
	Operation RecipeOperation
	// IdentityID is the identity that should have been refused, for a
	// cross-owner or cross-role finding.
	IdentityID string
	// OwnerIdentityID is the owner, or the allowed identity whose success was
	// the baseline.
	OwnerIdentityID string
	// Fixture is the resource the operation was addressed through, if any.
	Fixture *RecipeFixture
}

// RecipeOperation is an operation as it was assessed, without its host.
type RecipeOperation struct {
	ID           string
	Method       string
	PathTemplate string
	// BasePath is the path part of the operation's base URL, e.g. a
	// specification's server path.
	BasePath   string
	Parameters []Parameter
	// Security is the declared expectation, with nil meaning none was stated.
	Security    []SecurityRequirement
	SourceKinds []SourceKind
}

// RecipeFixture names the resource a finding was produced through. A
// configured fixture is looked up by id in the configuration in force; a
// created record is created again from its type's recipe, as its owner.
type RecipeFixture struct {
	ID         string
	Type       string
	Owner      string
	Provenance string
}

// RecipeOperationOf snapshots an operation for a recipe.
func RecipeOperationOf(op Operation) RecipeOperation {
	// A recipe names its inputs, not their schemas: the schema graph is the
	// specification's, and storing it in every recipe would multiply its size.
	//
	// The one value kept is an observed path parameter's: the id a front end
	// was seen calling the route with, which before observed paths were
	// templated was part of the path itself (ADR-0029).
	r := RecipeOperation{ID: op.ID, Method: op.Method, PathTemplate: op.PathTemplate}
	for _, p := range op.Parameters {
		p.Schema = nil
		if p.In != "path" {
			p.Observed = ""
		}
		r.Parameters = append(r.Parameters, p)
	}
	if u, err := url.Parse(op.BaseURL); err == nil {
		r.BasePath = strings.TrimRight(u.Path, "/")
	}
	if op.Security != nil {
		r.Security = append([]SecurityRequirement{}, op.Security...)
	}
	for _, s := range op.Sources {
		r.SourceKinds = append(r.SourceKinds, s.Kind)
	}
	return r
}

// Operation rebuilds the operation on a target origin.
func (r RecipeOperation) Operation(origin string) Operation {
	op := Operation{ID: r.ID, Method: r.Method, PathTemplate: r.PathTemplate,
		BaseURL: strings.TrimRight(origin, "/") + r.BasePath, Parameters: r.Parameters, Security: r.Security}
	for _, k := range r.SourceKinds {
		op.Sources = append(op.Sources, Source{Kind: k, Ref: "recipe"})
	}
	return op
}

// ExternalSource records where an imported observation came from.
//
// Everything here is the engine's own account of itself, kept verbatim. Sulayi's
// severity and confidence live on the Finding and mean something
// different: ZAP emits four risks and five confidences, Nuclei five severities
// and no confidence at all, and Semgrep a three-value severity. None of those
// scales maps onto another, and converting between them silently would be
// inventing precision (ADR-0005).
type ExternalSource struct {
	// Engine is the tool's identifier, e.g. "nuclei".
	Engine string
	// EngineVersion is what the tool reported about itself.
	EngineVersion string
	// Image is the digest-pinned image the engine ran from, so a report says
	// exactly which build produced this.
	Image string
	// RunID identifies the invocation within this assessment.
	RunID string
	// RuleID and RuleName identify the template, rule or plugin that fired.
	RuleID   string
	RuleName string
	// Severity and Confidence are the engine's own values, unconverted. Empty
	// when the engine does not express one.
	Severity   string
	Confidence string
	// Location is where the engine says the issue is: a URL, or a file and
	// line for a source scanner.
	Location string
	// Parameter names the input the engine implicated, when it says.
	Parameter string
	// References are the engine's classifications — CWE, CVE, WASC.
	References []string
	// RuleProvenance describes where the rule or template came from, so a
	// result can be reproduced against the same corpus.
	RuleProvenance string
}

// Disposition is what happened to one unit of intended work.
//
// The value is "executed" rather than "tested" on purpose: a check ran, which is
// a far weaker statement than "this operation was tested for security".
type Disposition string

const (
	// DispositionExecuted means the check ran and produced a usable outcome.
	DispositionExecuted Disposition = "executed"
	// DispositionBlocked means work was planned but could not run.
	DispositionBlocked Disposition = "blocked"
	// DispositionUntested means the surface exists but no work was planned.
	DispositionUntested Disposition = "untested"
)

// BlockedCause is the machine-readable reason a unit of work did not run.
// Reporting "blocked" without a cause would be as useless as reporting nothing.
//
// Consumers must treat an unrecognised cause as blocked rather than as success.
type BlockedCause string

const (
	CauseNone                  BlockedCause = ""
	CauseMissingIdentity       BlockedCause = "missing_identity"
	CauseMissingResource       BlockedCause = "missing_resource"
	CauseAuthenticationFailed  BlockedCause = "authentication_failed"
	CauseEngineUnavailable     BlockedCause = "engine_unavailable"
	CauseUnsupportedProtocol   BlockedCause = "unsupported_protocol"
	CauseEnvironmentMismatch   BlockedCause = "environment_mismatch"
	CauseInsufficientPrivilege BlockedCause = "insufficient_privilege"
	CauseSafetyPolicy          BlockedCause = "safety_policy"
	CauseIndeterminateOutcome  BlockedCause = "indeterminate_outcome"
	CauseTransportError        BlockedCause = "transport_error"
	CauseOutOfScope            BlockedCause = "out_of_scope"
	CauseNoOracle              BlockedCause = "no_oracle"
	CauseRateLimited           BlockedCause = "rate_limited"
	CauseAmbiguousDenial       BlockedCause = "ambiguous_denial"
	CauseCancelled             BlockedCause = "cancelled"
	// CauseBudgetExceeded means work stopped because it hit a time or output
	// budget. It is distinct from a crash: the tool was working, and what it
	// produced is incomplete rather than wrong.
	CauseBudgetExceeded BlockedCause = "budget_exceeded"
	// CauseNotInSpecification means a path exists that no specification or
	// adapter describes, so nothing states what it should do.
	//
	// It is the honest end state for discovered surface. A path found in a
	// JavaScript bundle is not known to be vulnerable, protected, public or
	// even callable: knowing it exists improves the account of what was not
	// assessed, and creates no expectation whatsoever.
	CauseNotInSpecification BlockedCause = "not_in_specification"
)

// Valid reports whether c is a known blocked cause.
func (c BlockedCause) Valid() bool {
	switch c {
	case CauseNone, CauseMissingIdentity, CauseMissingResource, CauseAuthenticationFailed,
		CauseEngineUnavailable, CauseUnsupportedProtocol, CauseEnvironmentMismatch,
		CauseInsufficientPrivilege, CauseSafetyPolicy, CauseIndeterminateOutcome,
		CauseTransportError, CauseOutOfScope, CauseNoOracle, CauseRateLimited,
		CauseAmbiguousDenial, CauseCancelled, CauseBudgetExceeded,
		CauseNotInSpecification:
		return true
	}
	return false
}

// CoverageEntry is one unit of intended work and its disposition.
//
// Entries are keyed by (subject, check) rather than by subject alone. A row
// saying "operation executed" without naming the check would imply the operation
// was tested for security generally, when in fact one check for one weakness
// class ran against it.
type CoverageEntry struct {
	// Dimension names what is covered, e.g. "operation".
	Dimension string
	// Subject identifies the thing covered within that dimension.
	Subject string
	CheckID string
	// IdentityID names the identity the work was performed as. For cross-owner
	// work this is the non-owner: the identity whose access was in question.
	IdentityID  string
	Disposition Disposition
	// ResourceID names the resource fixture this work addressed, and
	// OwnerIdentityID the identity that owns it. Both are empty for work that is
	// not about a specific resource.
	//
	// They are part of the ledger key rather than prose, because "identity B
	// cannot read resource X" and "identity B cannot read resource Y" are
	// different results and collapsing them would let one tested boundary stand
	// in for an untested one.
	ResourceID      string
	OwnerIdentityID string
	// Cause is required when Disposition is blocked.
	Cause  BlockedCause
	Detail string
	// EvidenceRefs reference the stored exchanges behind this row. A blocked row
	// with evidence is far more actionable than one without: it shows what the
	// target actually returned when the check gave up.
	EvidenceRefs []string
}

// Key returns the ledger key for an entry.
//
// The resource and its owner are part of the key. Without them, two cross-owner
// rows differing only in which resource was probed would collide, and the ledger
// would silently report one boundary as standing for both.
func (e CoverageEntry) Key() string {
	return strings.Join([]string{
		e.Dimension, e.Subject, e.CheckID, e.IdentityID, e.ResourceID, e.OwnerIdentityID,
	}, "\x00")
}

// CapturedRequest is a request as it was sent, after redaction. It lives in
// model rather than in the HTTP package so that classification and reporting can
// name it without depending on the transport.
type CapturedRequest struct {
	Method string
	URL    string
	Header map[string][]string
	Body   []byte
	// BodyTruncated is true when the body exceeded the capture limit.
	BodyTruncated bool
}

// CapturedResponse is a response as it was received, after redaction.
type CapturedResponse struct {
	Status        int
	Proto         string
	Header        map[string][]string
	Body          []byte
	BodyTruncated bool
	// Elapsed is how long the exchange took.
	Elapsed time.Duration
	// RemoteAddr is the address actually connected to, recorded so that a report
	// can show which address a hostname resolved to at the time.
	RemoteAddr string
}

// HeaderValue returns the first value of a header, matched case-insensitively.
func (r CapturedResponse) HeaderValue(name string) string {
	for k, v := range r.Header {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// HasHeader reports whether a header is present, matched case-insensitively.
func (r CapturedResponse) HasHeader(name string) bool {
	for k, v := range r.Header {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return true
		}
	}
	return false
}

// Exchange is a request/response pair, or a request and the error it produced.
type Exchange struct {
	Request  CapturedRequest
	Response *CapturedResponse
	// Err is a redacted error string. It is never a raw error, because Go's
	// url.Error renders the full URL including its query string.
	Err string
}

// OperationID builds a stable identifier for an operation, derived from method
// and path only so that it survives unrelated specification changes.
func OperationID(method, pathTemplate string) string {
	return fmt.Sprintf("%s %s", strings.ToUpper(strings.TrimSpace(method)), strings.TrimSpace(pathTemplate))
}

// SortOperations orders operations deterministically so reports and evaluation
// fixtures are reproducible.
func SortOperations(ops []Operation) {
	sort.Slice(ops, func(i, j int) bool {
		if ops[i].PathTemplate != ops[j].PathTemplate {
			return ops[i].PathTemplate < ops[j].PathTemplate
		}
		return ops[i].Method < ops[j].Method
	})
}

// authPathHints match routes where an unauthenticated sweep risks locking real
// accounts or burning one-time codes, and sign-out routes, where an
// authenticated control request would end the very session the run depends on.
var authPathHints = []string{
	"login", "signin", "sign-in", "authenticate", "auth/token", "oauth",
	"logout", "signout", "sign-out",
	"register", "signup", "sign-up", "password", "forgot", "reset",
	"verify", "otp", "mfa", "2fa", "token/refresh", "refresh-token",
}

// LooksLikeAuthRoute reports whether a path resembles an authentication route.
func LooksLikeAuthRoute(path string) bool {
	lower := strings.ToLower(path)
	for _, hint := range authPathHints {
		if strings.Contains(lower, hint) {
			return true
		}
	}
	return false
}
