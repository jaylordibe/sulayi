# Architecture

Status: M0–M5 are implemented and tested. This document describes the shape of the system
and marks clearly what exists today. See `docs/roadmap.md` for what is next and `README.md`
for the honest list of what Sulayi cannot yet do.

---

## 1. The one-sentence version

Sulayi produces an **account** of an assessment — what was tested, what was
blocked, what was never attempted, and why — and holds every contributor to it, its own
checks included, to evidence rather than to assertion.

It does that by deriving an **expectation** of how an application should behave from the
application's own metadata, observing how it **actually** behaves, and reporting the
difference. That machinery is unchanged by
[ADR-0017](adr/0017-reposition-to-coverage-and-verification.md); what changed is which end
of it is the product. The ledger is the deliverable, and the expectation is one of the
things that makes a row in it meaningful.

---

## 2. Pipeline

```
  Target + Scope
       │
       ▼
  Discovery ────────────────► Attack Surface (operations, inputs, hosts)
   • specification (file/URL)      each fact carries PROVENANCE
   • framework adapters (probes)
   • runtime observation
       │
       ▼
  Oracle derivation ────────► Expected behaviour
   • declared  (config, spec)      each expectation carries PROVENANCE
   • inferred  (adapter, source)   and is FALSIFIABLE
       │
       ▼
  Planning ─────────────────► Plan (checks × targets), gated by SAFETY PROFILE
       │                            everything not planned becomes a COVERAGE GAP
       ▼
  Execution ────────────────► Observations
   • native checks                 external engines are optional and swappable
   • external engines (Trivy, Gitleaks, opengrep/Semgrep,
     Nuclei, ZAP, Schemathesis)
       │
       ▼
  Outcome classification ───► ALLOWED │ DENIED │ NOT_FOUND │ ERROR │ INDETERMINATE
       │
       ▼
  Verification ─────────────► confirmed │ rejected │ blocked
       │                            strategy differs per vulnerability class
       ▼
  Evidence ─────────────────► redacted at capture, content-addressed, referenceable
       │
       ▼
  Findings + Coverage ──────► reports (JSON, SARIF)
```

> **Since S2** the specification is one source of surface, not a requirement:
> framework adapters, browser recordings and a bounded crawler supply operations, and a
> declared access policy supplies the oracle. See
> [ADR-0021](adr/0021-surface-without-a-specification.md) and threat model T-24.

**Two deviations from the originally proposed pipeline**, both deliberate:

1. **Outcome classification is its own stage.** Evidence from the reference applications
   showed that mapping a response to "allowed" or "denied" is application-specific and
   frequently ambiguous; burying it inside checks would have hard-coded a wrong
   assumption into every check. See ADR-0004.
2. **Threat modelling is not a pipeline stage.** It is an input to planning, not a
   runtime phase. Modelling it as a stage implied a capability we do not have.

---

## 3. Packages

Concrete types are preferred to interfaces. An interface appears only where a second
implementation genuinely exists or is imminent.

| Package | Owns | Status |
|---|---|---|
| `cmd/sulayi` | binary entrypoint | ✅ |
| `internal/cli` | command surface, exit codes, human output | ✅ |
| `internal/config` | `sulayi.yaml` loading, strict decode, semantic validation | ✅ |
| `internal/model` | the normalized application-security model | ✅ |
| `internal/scope` | the authorization boundary for every request | ✅ |
| `internal/httpx` | the only way to reach the network | ✅ |
| `internal/redact` | secret redaction at capture time (zero-dependency leaf) | ✅ |
| `internal/identity` | principals, credential sources, authenticated controls, liveness | ✅ |
| `internal/resource` | resource fixtures, ownership expectation, safe parameter binding | ✅ |
| `internal/adapter` | adapter contract, hostile-output validation, execution boundary, provenance merging | ✅ |
| `internal/proc` | one hardened subprocess supervisor, shared by adapters and engines | ✅ |
| `internal/scanner` | external engine contract, supervision, normalization, failure accounting | ✅ |
| `internal/scanner/*` | Nuclei, ZAP, Schemathesis, Trivy, Gitleaks, Semgrep/opengrep integrations | ✅ unit-tested; Trivy, Gitleaks, opengrep and Nuclei also run live (ADR-0030) |
| `internal/container` | Docker and Podman: digest-pinned runs with no network, no registry login, resource limits | ✅ |
| `internal/engines` | the embedded engine registry, install, verification and version selection | ✅ |
| `internal/gateway` | the engines' only route to a target: a no-network container relaying to Sulayi's client, with a per-run isolation probe | ✅ (ADR-0030) |
| `adapters/*` | out-of-process framework probes (Laravel, NestJS) | ✅ static tier (ADR-0014) |
| `internal/openapi` | specification ingestion → operations + declared expectations | ✅ |
| `internal/outcome` | response → access outcome classification | ✅ |
| `internal/check` | check implementations | ✅ |
| `internal/engine` | assessment lifecycle: plan, execute, record; owns the `Check` interface | ✅ |
| `internal/store` | run persistence, evidence storage, permissions | ✅ |
| `internal/report` | JSON, SARIF, Markdown and HTML renderers; owns the versioned wire DTOs | ✅ |

**Status is ⬜ until code for that package is merged with tests.** A project whose thesis
is honest accounting of what it could not test must not overstate its own completeness.
`scripts/verify-control-claims.py` runs in CI and fails the build if the threat model
cites a test that does not exist, so the same rule is enforced rather than merely
promised.

Coverage accounting has no package of its own: its types live in `model` and its
accumulation in `engine`, because a ledger that only appends and reads does not need one.

**Dependency rule.** `model` owns every type that two otherwise-unrelated packages must
both name, imports nothing outside the standard library, and carries **no JSON tags** — so
that renaming a field is never a breaking change to our published output. `redact` is a
zero-dependency leaf operating on bytes and headers. `report` owns the versioned wire DTOs
and the mapping from `model` to them; `store` persists those DTOs rather than the model, so
there is exactly one wire schema. Nothing depends on `cli`.

---

## 4. The normalized model

Framework-neutral by construction, and validated against two deliberately dissimilar
applications (`docs/research/reference-applications.md`).

- **Operation** — a callable unit of attack surface: method, path template, host,
  parameters, declared security requirements, provenance.
- **Identity** — an actor, with credentials the framework may use. Never invented.
- **Expectation** — what *should* happen for an (operation, identity) pair, with
  provenance and a falsifiable predicate.
- **Observation** — what *did* happen, with evidence references.
- **Outcome** — the classification of an observation, including `INDETERMINATE`.
- **Finding** — a difference between expectation and outcome, with severity, confidence,
  state and evidence.
- **CoverageEntry** — one unit of intended work and its disposition: tested, blocked
  (with cause), or untested (with reason).

Deliberately **not** in the model yet: tenancy relationships, workflows, resource
ownership graphs. The boundaries exist; the types do not, because inventing them without
a consumer would be speculative. See ADR-0009.

### Provenance

Every fact and every expectation records how it was obtained:

`declared` (the operator or the application stated it) → `inferred` (derived by analysis;
a hypothesis) → `observed` (seen at runtime) → `verified` (deterministically confirmed).

Provenance never upgrades itself. An inferred expectation that is contradicted becomes a
**rejected hypothesis**, which is a reportable outcome, not a finding.

---

## 5. Safety profiles

Strictly ordered: `safe` < `standard` (default) < `aggressive`. See
[ADR-0019](adr/0019-safety-enforced-at-the-http-client.md).

Enforcement has two layers. The planner computes the profile each (check, operation)
pair needs and records anything beyond the effective profile as **blocked with a
cause**. Then `httpx.Do`, which every request passes through, decides again from the
request itself: under `safe` nothing state-changing is sent; under `standard` only the
exact requests the planner registered for fixtures declared `disposable` (sealed before
execution); under `aggressive` anything in scope. A client with no guard behaves as
`safe`. The second layer is what makes a planning mistake, or a check sending something
other than what it planned, unable to change data.

`aggressive` additionally requires `target.disposable: true`, a typed confirmation of the
target origin, and exact-origin scope entries. Profiles never escalate implicitly; the
effective profile is recorded in every result.

The same choke point enforces the request budget, binds each identity's credential to
its target origin, and writes one line per request to `requests.jsonl`.

---

## 6. Evidence

- Redacted **at capture**, so secrets never reach disk (threat model T-06).
- Content-addressed and stored once; findings **reference** evidence rather than
  embedding copies.
- Stored under a per-run directory, `0700`/`0600`.
- An evidence source declares what it can prove. Critically, an audit-log source may
  **corroborate** a mutation but its silence proves nothing
  (`docs/research/reference-applications.md` §4).

---

## 7. Coverage

Coverage is a first-class output, not a summary statistic. It is a **ledger**: every unit
of intended work has a disposition.

A blocked entry names its cause — missing identity, missing resource, authentication
failure, engine unavailable, unsupported protocol, environment mismatch, insufficient
privilege, or safety policy. A percentage is reported only alongside the ledger, never
alone, and never as a claim about security.

**A run that executed no checks cannot report success.**

---

## 8. Identities and the authenticated control (M1)

> **Since S1** an identity may also sign in through the application's own login and
> keep its session alive, from a `--env` credentials file. The design, the safety
> exception it needs and its limits are in
> [ADR-0020](adr/0020-login-identities-and-credentials-files.md) and threat model T-23.
> The sections below describe the static-credential model, which is unchanged.

### The distinction the design turns on

An **identity** is a security principal: a stable id, a label, and a reference to how to
authenticate as it. **Authentication material** is the credential. They are separate types
with separate lifetimes and separate rules, and conflating them is the mistake this design
exists to avoid — an identity id belongs in every report, and a credential belongs in none.

```
Identity            (id, label, scheme, credential reference, optional canary)
   ↓  resolved once, at run start
CredentialSource    (env or file — never a value in sulayi.yaml)
   ↓
Secret              (String/GoString/MarshalJSON render a placeholder; Expose is the
                     single deliberate reader)
   ↓  registered with the redactor before the first request is possible
Control             (issues authenticated requests, tracks liveness)
   ↓  scope-enforced client, shared with anonymous traffic
Authenticated control request
   ↓
Material-equivalence comparison against the anonymous response
   ↓
confirmed, or suspected with the gap named
```

### Verification semantics

A finding rises to `confirmed` only when an authenticated control request **succeeded** and
its response was **materially equivalent** to the anonymous one. Material equivalence is a
conjunction: both classify as `allowed`, identical status, identical normalised content
type, identical JSON document shape (sorted key paths and value types, array indices
collapsed, values ignored), and no cache-hit indicator on the control.

Shape rather than bytes because real payloads carry volatile fields; shape rather than
status because status alone is what an SPA shell and a soft error envelope defeat.
Non-JSON bodies are unmodelled and never equivalent. Full reasoning in
[ADR-0012](adr/0012-authenticated-control-and-material-equivalence.md).

**Inference runs one way.** A control that succeeds and matches raises a finding. A control
that is absent, unusable, rejected, erroring or different only ever leaves it suspected.
There is no branch in which an authentication failure makes an operation look protected,
because a finding is raised by an anonymous success and never by an authenticated failure.
That asymmetry is what makes a missing credential incapable of producing a clean result.

### Liveness and temporal validity

The canary is an operation the **operator supplies**. Probing `/me` or `/whoami` on the
assumption they exist yields a 404 on most applications, which is indistinguishable from an
expired credential — the canary would then declare the identity dead and block the run.

Three states, because two would force a lie: `unknown` (no canary, or none has run yet),
`good`, `bad`. Unknown is not a synonym for good.

The canary runs at the start of a run, at the end, and whenever an authenticated request
returns something consistent with an invalid credential. That last trigger is event-driven
rather than periodic: a timer probes when nothing has happened and stays silent when
everything has, whereas probing at the moment a credential first looks wrong finds the
expiry with the smallest possible uncertainty window.

A canary observes an expiry when it next runs, not when it happens. So `(lastGood,
firstBad]` is a window in which validity is genuinely unknown, and work corroborated by a
control issued inside it is re-scored:

| | |
|---|---|
| ledger row | `blocked{authentication_failed}`, with the window stated |
| confirmed finding | demoted to `suspected`, corroboration withdrawn and explained |
| the finding itself | **kept** — the anonymous observation never involved the credential |

Deleting the finding would let an expired token hide a real bypass, which is the
false-assurance failure wearing a different hat.

### What the ledger gained

Coverage now has a second dimension, `identity`, carrying one row per configured principal:
executed when a canary confirmed it, `blocked{missing_identity}` when the credential could
not be resolved, `blocked{authentication_failed}` when the target rejected it, and
`untested{no_oracle}` when no canary is configured. Headline counts filter to the
`operation` dimension, so configuring an identity cannot inflate the number of checks a run
claims to have executed.

### Not in M1

One identity is used as the control. The type carries a slice so a second can be added
without reshaping callers, but *choosing between* identities, cross-identity probes, owned
resources and BOLA are M2. OAuth2, OIDC, browser login, cookie-session establishment and
refresh rotation are not implemented; each needs multi-step state, and a half-implemented
login flow that silently falls back to anonymous is exactly the false assurance this
project exists to prevent.

---

## 9. Cross-owner testing (M2)

### The primitive

```
identity A ──owns──▶ resource X
     │                   ▲
     │ owner control     │ owner re-check
     ▼                   │
   reachable ──▶ identity B probes X ──▶ still reachable?
                          │
                          ▼
              denied / not_found  →  boundary verified
              allowed             →  is it really X?
```

Three requests for a read, in that order, and all three matter. The owner control
proves the fixture is real and reachable. The probe is the actual question. The
re-check proves the resource did not vanish underneath the test — without it, a
record deleted between the first two requests makes B's 404 read as an enforced
boundary, which is an untested control reported as working.

### The fixture

A fixture is a resource the assessment knows exists, knows who owns, and knows how
to address. It carries a stable id, a logical type, an owner identity, the values
that fill an operation's declared parameters, its provenance, and — required — the
expectation for non-owners.

It deliberately has no notion of a primary key, a foreign key, a tenant column or
an ORM relation. The two reference applications disagree about all of them: one
expresses ownership as a membership row with no owner column anywhere, the other
has no tenancy at all. Parameter values are the only thing every application has
in common.

**Ownership expectation is declared, never inferred.** `crossOwnerAccess` is
`denied` or `allowed` with no default. Assuming that every owned resource is
private would report every deliberately shared record as a broken access control.

**Provenance is recorded.** M2 produces only `configured` fixtures. The
`api-created` value exists in the model so the report schema does not have to
change when provisioning is built, and nothing produces it yet. Ownership is never
inferred from a value merely appearing in a response — a list endpoint returns
other people's identifiers all day.

### Parameter binding

Binding works from the parsed parameter list, not by substituting into path text.
Values are refused at load if they could change the URL's shape, encoded exactly
once, and the finished URL is re-parsed and checked against the operation's own
origin. See T-17.

### Verification

| | Confirmed only when |
|---|---|
| Read | the non-owner's outcome is `allowed`, its response is materially equivalent to the owner's (M1's comparison), **and** it can be tied to *that resource* — a fixture value at the same JSON path in both, or byte-identical bodies |
| Write | the **owner's own view** changed, field by field, and only for fields that did not already hold the written value |

Shape agreement alone is not resource identity: two orders have the same shape, so
an application that quietly returns the caller's own record would match perfectly.
An HTTP status is never evidence of a write. Both claims are backed by tests that
fail when the corresponding discriminator is removed.
[ADR-0013](adr/0013-cross-owner-verification-semantics.md) carries the reasoning.

### Safety

A cross-owner write needs a `mutation` block on the fixture, and either the fixture
declared `disposable` (under `standard`, as the exact registered request only) or the
`aggressive` profile. A write with no
readable operation to observe it is refused rather than sent. Restoration is
attempted as the owner and verified by re-reading; a failure becomes run-level
tool state, never a buried detail.

### Coverage

A third ledger dimension, `ownership`, keyed by (operation, check, non-owner,
resource, owner) so that two boundaries differing only in the resource cannot
collapse into one row. The summary lists the tuples actually exercised and states
that they imply nothing about any other resource, pair or operation. There is no
percentage: the number of ownership boundaries an application has is unknowable
from a specification, so a denominator would have to be invented.

Identity rows remain preconditions and are not counted as executed work.
Ownership rows are counted, because a probed boundary is assessment.

### Bounded planning

Fixtures multiply operations by identities. Planning is capped, and work beyond
the cap becomes an untested row rather than a silent omission. With explicitly
configured fixtures the product is small; the bound exists because the planner is
where a future fixture source would make it large.

### Not in M2

No tenancy graph, no permission catalog, no role matrix, no privilege escalation,
no BFLA, no workflow or state-machine testing, no framework adapters, no
source-code or database ownership inference. Cross-owner `DELETE` is out of scope:
it destroys the fixture and proves nothing a `PATCH` does not. API-created
fixtures are deferred to environment provisioning.

---

## 10. Framework adapters (M3)

### What crosses the boundary

```
application source ──▶ adapter ──▶ versioned JSON ──▶ hostile-input validation
                                                              │
                                                              ▼
                                                   normalized facts
                                                              │
                                                              ▼
                                            provenance merging with OpenAPI
                                                              │
                                                              ▼
                                                          oracle
                                                              │
                                                              ▼
                                              runtime checks produce evidence
```

The core consumes facts, never constructs. It has no idea what a middleware
group or a guard is, and a test asserts that mechanically over the parsed AST
rather than by review — the first `if framework == "laravel"` always looks like
a small pragmatic exception.

The reason is concrete rather than aesthetic. In Laravel, a route with no
authentication middleware is unprotected. In NestJS under a global `APP_GUARD`,
an operation with no decorator is protected. **The same syntactic absence means
opposite things.** A core that learned either rule would be wrong about the
other, so both rules live in their adapters and the contract carries only the
conclusion.

### Extraction tiers and what they earn

| Method | Executes target code | Provenance |
|---|---|---|
| `framework-native` | **yes** | `declared` |
| `static-ast` | no | `inferred` |
| `static-lexical` | no | `inferred` |

The adapter states the method; the **core** maps it onto provenance. There is no
confidence field an adapter can set, so provenance spoofing requires
misreporting what was done — which appears in the report. No method reaches
`observed` or `verified`: reading source never establishes what a request does.

Framework-native extraction is refused unless the operator sets
`adapters.trust: execute-target-code`, because asking a framework to describe
itself means booting it. M3 ships only the static tier
([ADR-0014](adr/0014-adapter-contract-and-extraction-trust.md)).

### Merging

| Specification says | Adapter says | Result |
|---|---|---|
| nothing | protected / public | **new** — the operation gains an expectation it did not have |
| protected | protected | corroborated |
| public | protected | **conflict** — expectation withdrawn from both, reported |
| protected | public | **conflict** — expectation withdrawn from both, reported |
| anything | `unknown` | recorded, nothing added |

Nothing overwrites anything. Choosing between two of the application's own
artefacts with no evidence would be a guess, and which one won would depend on
the order sources were read in. An operation only an adapter knows about is
recorded and **not** tested: that is undocumented-surface discovery, which is a
different milestone.

### Facts are expectations, never evidence

An adapter saying an operation is protected does not establish that it is. It
supplies the oracle; the runtime checks supply the evidence. So an
adapter-derived expectation can make an operation *testable* — moving it from
`untested{no_oracle}` to an executed check — and the finding that results stays
**suspected**, because a static reading proves nothing about what a request
would do.

That distinction is the reason this project exists, and the report states it in
words rather than leaving it to be inferred.

### Containment

Adapters are opt-in, never discovered from a target repository, and run as
subprocesses with an explicit argument vector and no shell. The environment is
built from nothing — not even `PATH` — and this tool's own identity credentials
can never be forwarded. Output is bounded, both pipes are drained concurrently,
and a cancelled adapter's process group is killed. Its document is size-bounded
before parsing, version-checked before interpretation, and validated fact by
fact. See threat model T-18.

A failed adapter contributes nothing and leaves the oracle exactly as it was,
saying so: *this does not mean the application has no controls; it means none
were read.*

---

## 11. External engines (M4)

Superseded in part by ADR-0030: engines run only as digest-pinned containers with no
network, and those that test a running application reach it through the gateway, which
sends each request through `httpx.Client`. What follows about results still holds.

```
Nuclei / ZAP / Schemathesis / Trivy / Gitleaks / opengrep
        │  container: digest-pinned, no network, read-only, limits
        │  gateway (target-facing only): every request through httpx.Client
        ▼
   structured output
        │  bounded, sanitized, redacted
        ▼
    OBSERVATION  ──────────────▶  ledger row (executed / blocked / partial)
        │
        ▼
   finding: state=observed, severity=unassessed
        │
        ▼
   Sulayi verification (if any exists for the class)
        │
        ▼
   suspected / confirmed / rejected
```

The vertical line matters more than the boxes. An external alert enters at
`observed` and only Sulayi's own deterministic verification can move it. Where
this project has no verification for a class — which is most of what these
engines find — `observed` is the final state, and that is the honest answer
rather than a gap.

### An alert is not a finding

`ToFinding` takes no state parameter. There is no argument any caller could pass
that would produce `suspected` or `confirmed`, because there is no fact about an
external alert that would justify one.

Sulayi's severity for an imported result is `unassessed`: a value with no rank,
so it cannot satisfy a policy threshold and cannot fail a build. The engine's own
severity and confidence sit beside it, verbatim. ZAP emits four risks and five
confidences, Nuclei five severities and no confidence, Semgrep three levels —
none maps onto another, and converting between them would invent precision
(ADR-0005, ADR-0015).

**Agreement between engines is not verification.** There is no rule anywhere that
promotes a finding because two tools reported it.

### Supervision

Shared with the adapter boundary, so there is one implementation of each
guarantee: explicit argument vector and never a shell; environment built from
nothing, with this tool's identity credentials refused even when configured; the
child in its own process group so cancellation reaches a JVM or a browser it
started; `WaitDelay` against a held-open pipe; both pipes drained concurrently
and bounded; a private workspace removed afterwards.

### Coverage is earned, not assumed

| Outcome | Ledger | Coverage claimed |
|---|---|---|
| completed | executed | the classes its normalizer reported |
| partial | blocked `budget_exceeded` | **none** — results retained and marked |
| blocked | blocked, with the cause | **none** |
| not enabled | no row — see below | none |

A class leaves `classesNotAssessed` only when an engine completed *and* reported
it covered, which a partial run and a passive ZAP scan both decline to do. Even
then it stays in the list, qualified with the engine, its version and its corpus:
"assessed by Nuclei 3.11.1 against these templates" and "assessed" are different
claims.

An engine nobody enabled produces no ledger row, because the ledger accounts for
work that was *planned*. It is not hidden — it appears in the engine account as
skipped, and its classes stay in `classesNotAssessed`.

### Not in M4

No injection engine, no CVE matcher, no static-analysis engine, no payload
library, no rule or template corpus, and no installer. If implementing something
here would mean writing payload generation or taint analysis, it belongs to the
engine, not to this project.

---

## 11a. Surface beyond the specification (M5)

`internal/discovery` closes the gap between "coverage of the specification" and
"coverage of the application". Before it, a route the specification omitted
contributed no ledger row at all: it was not untested, it was invisible.

### What it reads, and the complete list of what it requests

```
target root  ──(Link headers)──────────────► path candidates
     │        └(<script src> only)──► same-origin scripts ──(literals)──► path candidates
     ├── /robots.txt ─────────────────────────────────────────────────► path candidates
     └── 5 well-known metadata documents ───────────────────────────► path candidates
```

That diagram is exhaustive. One function makes requests, it has four call sites,
and **nothing discovered is ever fetched** — the set of URLs discovery will
request is fixed before any target output is read. That is what makes SSRF a
non-question here rather than a control to audit.

It is not a crawler and cannot be configured into one: no anchors, no forms, no
iframes, no sitemap, no source maps, no script-inside-a-script, no recursion, no
queue, no depth, no wordlist.

### Path candidates are not operations

`model.PathCandidate` carries a path, provenance, and a method *only when a
source established one*. An `Operation` has a method by definition; a discovered
string does not, and inventing one would produce an invented request and an
invented conclusion. The identity of a method-less candidate is `path /x`, which
cannot collide with the operation `GET /x`.

The single exception runs through a framework adapter: an adapter that reports
`GET /hidden` read the routing table, so the method is known and the expectation
comes from the same source that would have supplied it had the route been
documented. Those are adopted into the assessed surface behind a switch.

### Merging

One route named by the specification, an adapter and a bundle is **one** surface
item with three sources. Concrete URLs match templated operations segment-wise,
so `/api/users/42` corroborates `GET /api/users/{id}` rather than appearing as an
undocumented route — without that, every identifier a bundle embeds would fill
the undocumented list with noise.

### The ledger, and what discovery does not create

Dimension `path`, disposition `untested`, cause `not_in_specification`, counted
in the headline untested figure — because "surface that exists and was not
assessed" is exactly what that counter means.

No security expectation is ever derived from a name. `/admin` is a string, and
`Disallow: /admin` is a request to search engines. Discovery improves the account
of what was not assessed; it creates no expectations.

### Bounded, deterministic, and honest about stopping

Every parser is a single-pass scanner with no regular expression, because the
input is a target-controlled string of arbitrary size. Budgets bound requests,
bytes, scripts and candidates at four levels, and incompleteness propagates from
every level to the result: a truncated pass can never report itself as a finished
one. Discovery is sequential and its output sorted, so the ledger does not depend
on scheduling.

No completeness percentage is produced anywhere. There is no denominator, and
inventing one would be this project's own thesis failing about its own coverage.

---

## 12. Failure semantics

- An engine crash is an engine crash. It becomes a blocked coverage entry and a recorded
  tool failure — never an absence of findings.
- Partial assessments are first-class and are reported as partial.
- Exit codes distinguish *"ran cleanly, nothing found"* from *"could not run"* from
  *"policy threshold exceeded"*.

---

## 13. What is intentionally missing

A crawler or API-inventory product; the adversarial authorization engine; tenancy;
workflows; environment provisioning; assessment comparison; SQLite; the dashboard; AI.

Each is absent because building it now would mean shipping an unproven abstraction. The
seams are documented so the additions are leaves rather than rewrites.
