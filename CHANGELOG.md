# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[semantic versioning](https://semver.org/) — with the caveat that, before 1.0, output
schemas may change between minor versions. Each schema carries its own version string so a
consumer can detect a change rather than misparse.

## [Unreleased]

## [0.2.1] — 2026-12-11

Release notes written for users are in [docs/releases/v0.2.1.md](docs/releases/v0.2.1.md).

### Fixed

- **A specification larger than 1 MiB fetched by URL is read whole.** It was cut at the
  evidence limit and reported as malformed. A specification found at a well-known path or
  named by `discovery.openapiURL` now has the same 16 MiB limit as one read from a file, and
  one past it is refused for its size.

## [0.2.0] — 2026-12-10

Adds a headless browser for single-page applications. Release notes written for users are
in [docs/releases/v0.2.0.md](docs/releases/v0.2.0.md).

### Added

- **A headless browser for single-page applications** ([ADR-0026](docs/adr/0026-headless-browser-with-no-network-of-its-own.md)),
  off unless `discovery.browser.enabled: true`. Sulayi loads the target's pages in a locally
  installed Chrome or Chromium as the anonymous caller and as each identity, follows rendered
  links including client-side routes, and adds what the front end requests to the surface. The
  browser has no network of its own: every request a page makes is sent or refused by
  Sulayi's client, a state-changing one is recorded and never sent in any profile, and
  everything else fails closed. The protocol runs over a pipe, with no port and no new
  dependency; Sulayi never downloads a browser. `sulayi doctor` reports which one it would run.

### Changed

- **Observed query parameter names are kept.** A browser recording (`--har`) now contributes
  the names of each request's query parameters, never their values, so the injection checks
  have something to inject into; previously query strings were dropped entirely.

## [0.1.0] — 2026-11-27

First public release. There is no earlier published version, so this section is the whole
history rather than a delta: first the work since the project became Sulayi, then the
AppSec Framework milestones it grew from. Release notes written for users rather than
contributors are in [docs/releases/v0.1.0.md](docs/releases/v0.1.0.md), and the
measurement on real applications in
[docs/evaluation/mvp-measurement.md](docs/evaluation/mvp-measurement.md).

### Changed

- **Renamed to Sulayi** ([ADR-0018](docs/adr/0018-product-identity-sulayi.md)). The module is
  `github.com/jaylordibe/sulayi`, the CLI is `sulayi`, the assessment command is
  `sulayi attack` (was `appsec scan`; no alias), the configuration is `sulayi.yaml` with
  `apiVersion: sulayi/v1alpha1`, the run directory is `.sulayi/`, and the report, run,
  evidence and adapter schema identifiers use the `sulayi` namespace. An `appsec.yaml` or
  `apiVersion: appsec/v1alpha1` is refused with a migration message rather than ignored.
- **ZAP is gated at the `aggressive` profile in every mode.** Passive mode relied on
  `-quickprogress`, which ZAP documents only as a progress display, so its passivity is
  unproven.
- **Profiles are `safe`, `standard` (default) and `aggressive`**
  ([ADR-0019](docs/adr/0019-safety-enforced-at-the-http-client.md)). `discovery`,
  `verification`, `intrusive` and `authorizeIntrusive` are refused with a migration
  message. `aggressive` requires `target.disposable: true`, a typed confirmation of the
  target origin (`--yes` with no terminal) and exact-origin scope entries.
- **Nuclei and ZAP are blocked in every profile**: they open network connections Sulayi's
  scope enforcement cannot constrain. Enabling them records a blocked row and a
  COVERAGE REDUCED notice; neither is started, and `doctor` does not execute them.
- The terminal heading for incomplete components is now "COVERAGE REDUCED … did not run
  or did not complete", because a blocked engine did not fail.
- A cross-owner write's cleanup failure is reported as `cleanupIncomplete`, separately
  from `toolFailures`.
- Interrupted, timed-out and budget-exhausted runs exit 4 (aborted).

### Added

- **MVP measurement** ([ADR-0025](docs/adr/0025-mvp-measurement-method.md)): a manual
  workflow that runs Sulayi three times each against OWASP Juice Shop and OWASP crAPI at
  pinned digests and scores the runs against ground truth written from their source.

- **`sulayi verify <finding>` and `sulayi report`**
  ([ADR-0024](docs/adr/0024-verify-a-finding-from-its-recipe.md)). Every finding Sulayi
  produces carries a recipe and a short ref; `verify` re-runs that one check on that one
  operation through the ordinary pipeline, with fresh sign-ins and the current
  configuration, as a new run linked to the original, and reports **reproduced** (exit 1),
  **fixed** (exit 0) or **inconclusive** (exit 3). A route that no longer answers a
  signed-in GET is inconclusive, never fixed. `report` prints a stored run's summary and
  findings offline. The report schema is now `sulayi.report/v1alpha2`.

- **Injection and misconfiguration checks**
  ([ADR-0023](docs/adr/0023-injection-and-misconfiguration-checks.md)):
  `sql-injection-boolean`, `reflected-xss`, `template-injection`, `open-redirect`,
  `cors-credentialed-origin` and `stack-trace-disclosure`, in query and path parameters of
  GET operations. Every payload is in a closed catalogue with an impact class (inert,
  evaluating, query-altering) that the HTTP client enforces by recognising the payload in
  the request: `safe` sends inert payloads only, and no profile sends the others outside a
  GET or HEAD. The not-assessed list now qualifies SQL injection, XSS and function-level
  authorization by what was actually tested instead of listing or dropping them whole.

- **Authorization across accounts and roles**
  ([ADR-0022](docs/adr/0022-authorization-across-accounts-and-roles.md)). `records[]`
  declares how to create a record; Sulayi creates one as each identity, probes it from the
  others through the existing cross-owner read check, and deletes it afterwards, verifying
  each is gone. `access.owned` and `access.roles` declare which records belong to their
  creator and which reads only some roles may call; a new `cross-role-read` check compares
  each other identity with an allowed one. `liveness.self` reads an identity's own id. The
  report gains `records`, and the ledger a `role` dimension. Under `standard`, the guard
  permits each declared creation and the deletion of exactly what it created, once each.

- The runs directory writes its own `.gitignore`, so evidence is not committed from a
  repository whose ignore rules predate the rename.
- **State-changing requests are decided in `httpx.Do`.** Under `standard`, only exact
  requests registered for fixtures declared `disposable` (`resources[].disposable`) are
  sent, changing only their configured fields, never `DELETE`. `assessment.stateChangingOperations`
  marks read-only-method operations that change state.
- **Interrupt handling.** SIGINT/SIGTERM cancel the run and kill child process groups;
  restoration after a cross-owner write runs on a detached, 30-second-bounded context.
- **Limits.** `assessment.maxRequests` (default 1,000) and `assessment.maxDurationMinutes`
  (default 30), with a finite restoration allowance; reported in the summary and in
  `run.requests`, `run.requestLimit`, `run.cleanupRequests` and `run.stoppedEarly`.
- **Request log.** `requests.jsonl`: one redacted line per request, refused ones included.
- An identity's credential is sent only to its target's origin.
- **Login identities** (`authentication.type: login`, [ADR-0020](docs/adr/0020-login-identities-and-credentials-files.md)):
  sign in through the application's own login request — a JSON or form body built from
  references, an optional GET/HEAD preflight, and a session that is a bearer token read
  by JSON pointer or the cookies the login sets, with optional CSRF cookie-to-header.
  The configured login is the one state-changing request every profile permits, and
  only through the HTTP client's authentication path.
- **`--env <file>`** on `attack` and `doctor`: a credentials file from which only the
  names `sulayi.yaml` references are read, held in memory and never exported. A file git
  tracks is refused; an unignored or loosely permissioned one is warned about. `${NAME}`
  expands from the shell or an earlier line, as other dotenv loaders do; there is no
  command substitution.
- **Bounded re-authentication**: a login identity signs in again when its canary answers
  401 or 419, at most three times a run, one at a time; the failed request is never
  replayed, and results from every dead interval are withdrawn.
- `identities[].role`, reported in the terminal and in `report.json` with
  `reauthentications` and `untrustedIntervals`.
- Sign-out routes (`logout`, `signout`, `sign-out`) are excluded from the sweep by
  default, so an authenticated control request cannot end the run's session.
- Reference-application login configurations in `evals/reference/`, run by the
  reference workflow against the seeded accounts of both starters.
- **Assessment without an OpenAPI document** ([ADR-0021](docs/adr/0021-surface-without-a-specification.md)):
  a specification is now one source of surface among framework adapters (whose routing
  table is the whole surface when there is no specification), `--har` browser recordings
  (discovery only: methods and paths are read, nothing is replayed or stored), and a
  bounded same-origin GET crawler (`discovery.crawl`, on by default) that runs as the
  anonymous caller and each signed-in identity, never submits a form, runs no script and
  never requests a sign-out or other authentication route.
- **Declared access policy** (`access.protected` / `access.public` path patterns): the
  oracle for routes no specification describes, confirmable only through the existing
  verification; conflicts with the specification or an adapter are reported.
- A GET route reached by link only while signed in is given an inferred expectation;
  findings on it are suspected, and are raised only when an anonymous caller receives what
  the signed-in one did.
- The report's `surface.sources` and the terminal summary account for the recording, each
  crawl, the access policy and inferred routes.

### Fixed

- Cross-role work was not counted as executed, so a run whose only executed work was
  cross-role probes reported its confirmed findings under "this assessment executed no
  checks" and exited 3.
- An OpenAPI document's absolute `servers` URL replaced the target's host, so a
  specification written for `localhost` sent nothing to a target given as `127.0.0.1`:
  every operation was refused by scope. The document now contributes only its path, on
  the target the operator named, and a replaced host is reported as a warning.
- A single-page application's index page at a well-known specification path stopped the
  run as a malformed document, even with a browser recording supplied. An HTML page at a
  probed path is now an absence; a document named with `--spec-url` is still parsed.
- Findings against an expectation a framework adapter inferred could be confirmed,
  contrary to the documented rule; they now stay suspected.
- Operations adopted from a framework adapter had no base URL, so every check against
  them was refused by scope and they were never tested.
- A `${NAME}` reference in a `--env` file was sent literally, so the Laravel starter's
  seeded accounts could not sign in.

- A scope `pathPrefix` could be escaped with dot segments, encoded dot segments or a
  sibling prefix (`/apiv2` under `/api`).
- `Set-Cookie` attributes were learned as secrets, redacting the target's hostname from
  later evidence.
- Restoration after a cross-owner write used the assessment's context, so cancelling the
  run could leave a fixture modified with nothing reported.
- Budget, safety and cancellation errors were reported as `transport_error`.
- Errors returned by the HTTP client carried unredacted text, including the full request
  URL, into ledger details and the report.
- A request waiting for a pacing slot when the client closed was released and sent
  unpaced.
- `doctor` reports where a blocked engine is installed, without executing it.

### Added — foundation (AppSec Framework)

- Initial project foundation: research, threat model, architecture and ten ADRs.
- `appsec` CLI with `scan`, `init` and `doctor`, and a documented exit-code contract that
  distinguishes "ran cleanly" from "executed nothing".
- Framework-neutral domain model (`internal/model`) carrying no wire-format tags.
- Scope enforcement as an allowlist, checked on the URL before DNS is emitted and on every
  resolved address at dial time, with cloud-metadata and transition ranges denied.
- Scope-enforcing HTTP client with proxy inheritance disabled, keep-alives disabled,
  Happy Eyeballs disabled, bounded response reading and no automatic redirect following.
- Capture-time secret redaction, including credentials learned at runtime, with HMAC
  fingerprints under a per-run key held outside the report.
- OpenAPI 3.x ingestion with correct security-requirement semantics, external `$ref`
  refusal, and oracle-fidelity grading. Swagger 2.0 is refused rather than half-parsed.
- Access-outcome classification with a first-class `indeterminate` result and support for
  application-supplied error-code signals.
- The `declared-auth-not-enforced` check (CWE-306), with a verification ladder that
  excludes catch-all routes, HTML shells, cached responses, soft denials and
  non-reproducible successes.
- Coverage ledger keyed by (operation, check) with machine-readable blocked causes, plus
  surface-completeness and unassessed-class disclosures.
- JSON and SARIF 2.1.0 reporting; SARIF output is validated against the OASIS schema in
  tests and carries `partialFingerprints` from the first release.
- Run store with atomic writes, `0700`/`0600` permissions, content-addressed evidence and
  path-traversal and symlink refusal.
- Offline evaluation harness with paired known-vulnerable and known-secure fixtures.

### Added — M1: identities and an authenticated control request

- `internal/identity`: a framework-neutral identity model in which a principal holds a
  *reference* to a credential and never the credential itself. Credentials resolve from an
  environment variable or a file; `appsec.yaml` has no field that accepts a value, and no
  CLI flag does either.
- A `Secret` type whose `String`, `GoString` and `MarshalJSON` render a placeholder, so
  `%v`, `%+v`, `%#v`, structured logging, error formatting and whole-struct JSON marshalling
  are all closed at once rather than at every call site.
- Bearer and header API-key authentication. Header names are validated as RFC 9110 field
  names, and headers controlling message framing, the connection or the tool's
  identifiability are refused. Query-string API keys are deliberately not supported.
- An authenticated control request in the declared-auth check. A finding reaches
  `confirmed` only when the control succeeded and its response was materially equivalent to
  the anonymous one — same outcome, status, content type and JSON document shape, with no
  cache hit on the control. Everything else stays `suspected` with the gap named.
- An identity liveness canary on an operator-nominated safe operation, with three states,
  and conservative re-scoring of any work corroborated inside the window between the last
  confirmed-good probe and the first bad one.
- A second coverage dimension, `identity`, so that an authentication limitation is visible
  in the ledger rather than only in a finding's prose. Headline counts filter to the
  `operation` dimension so configuring an identity cannot inflate them.
- `identities` in the JSON report and SARIF run properties, and an
  `assurance.authenticatedControl` statement, because "no confirmed findings" means
  something different depending on whether an authenticated baseline existed.
- `appsec doctor` reports whether each identity's credential is available, by location,
  and never its value.
- Evaluation fixtures for a real bypass, a correctly protected operation, three misleading
  200 responses, a missing credential, a rejected credential, mid-run invalidation, a
  malicious off-origin redirect, and an end-to-end search of the whole run directory for the
  credential.

### Security hardening found by adversarial review of M1

- Refuse to confirm on a cached authenticated control response. An intermediary serving the
  anonymous response back for the authenticated request would have made the two trivially
  equivalent and confirmed a bypass that did not exist. Found by review, reproduced by test,
  and the test fails without the guard.

### Added — M2: two identities and one owned resource (BOLA)

- `internal/resource`: a framework-neutral resource fixture — a stable id, an owner
  identity, a required cross-owner expectation, the values that fill an operation's
  declared parameters, and provenance. It carries no notion of a primary key, foreign key
  or tenant column, because the two reference applications disagree about all of them.
- Safe parameter binding. Values that could change a URL's shape are refused at load
  rather than escaped; binding works from the parsed parameter list, encodes exactly once,
  and re-parses the finished URL to check the origin is unchanged.
- `cross-owner-resource-read`: owner control, cross-owner probe, owner re-check. A denial
  is verified only when the owner could read the resource both before and after and both
  identities are live. A finding is confirmed only when the non-owner's response is
  materially equivalent to the owner's **and** can be tied to that specific resource.
- `cross-owner-resource-write`: read as the owner, write as the non-owner, read as the
  owner again. Confirmed only when the owner's own view changed, field by field. Requires
  the intrusive profile, `authorizeIntrusive`, and an explicit `mutation` block. The
  changed fields are restored as the owner and the restoration is verified; a failure
  becomes run-level tool state.
- A third coverage dimension, `ownership`, keyed by resource and owner as well as by
  operation and identity, so two boundaries differing only in the resource cannot collapse
  into one row. The summary lists the tuples exercised and carries no percentage.
- Resource fixtures also make parameterised operations testable by the declared-auth
  check, which previously reported every one of them as untestable.
- `resources` in `appsec.yaml` with JSON Schema validation, and an `ownership` section in
  the JSON report and SARIF run properties.
- Paired evaluation fixtures: vulnerable and secure applications differing only in whether
  the read is scoped by caller, plus 403 denial, application-error-code denial, shared
  resources, four misleading-200 responses, unreachable fixtures, dead owner and dead
  attacker identities, mid-test resource disappearance, parameter injection, malicious
  redirects, credential isolation under `-race`, and vulnerable/secure/fake-success
  mutation.

### Added — M3: framework adapters (static tier)

- `internal/adapter`: a versioned, schema-validated contract (`appsec.adapter/v1alpha1`) in
  which adapters report *conclusions* — `operation.authentication`,
  `operation.authorization`, `operation.ownership` — rather than framework constructs. The
  core contains no middleware, guard, gate or decorator, asserted mechanically over its
  parsed AST rather than by review.
- Adapter output is treated as hostile input: size-bounded before parsing, version-checked
  before interpretation, strictly decoded, and validated fact by fact. An unknown contract
  version is refused rather than interpreted. An adapter that contradicts itself about one
  subject has **both** assertions withdrawn.
- An execution boundary with an explicit argument vector and no shell, an environment built
  from nothing — not even `PATH`, and never this tool's own credentials — bounded and
  concurrently drained pipes, a timeout, and process-group cleanup.
- Provenance merging. Agreement corroborates, disagreement withdraws the expectation from
  both sources and is reported, and an adapter-only operation is recorded but not tested.
  The adapter states its extraction *method* and the core decides what that is worth; no
  method reaches `observed` or `verified`.
- Reference adapters for Laravel and NestJS that read source and execute nothing, with
  golden and negative fixtures. Both reach the same normalized conclusions from opposite
  syntax: a Laravel route with no auth middleware is unprotected, while a NestJS operation
  with no decorator under a global guard is protected.
- An `adapters` section in the JSON report and SARIF run properties, stating in words that
  a fact is an expectation and not evidence that a control works.
- `docs/adapters/contract.md` for adapter authors in any language, plus
  `schemas/appsec.adapter.schema.json` and a test asserting the schema and the parser
  cannot drift apart.

### Added — M4: external engines

- `internal/proc`: one hardened subprocess supervisor, shared with the M3 adapter boundary
  rather than duplicated. Explicit argument vectors and never a shell, an environment built
  from nothing, process groups so a cancelled child's descendants die with it, `WaitDelay`
  against a held-open pipe, and both pipes drained concurrently and bounded.
- `internal/scanner`: one engine contract every engine shares — identify, detect, gate by
  profile, invoke, normalise — with a private per-run workspace that is always removed.
- External results enter as `observed` and stay there. `ToFinding` takes no state
  parameter, so no caller can produce anything else. AppSec severity is a new
  `unassessed` value with no rank, which cannot satisfy a policy threshold: an unverified
  scanner alert can never fail a build. Each engine's own severity and confidence are
  preserved verbatim in `ExternalSource`.
- Nuclei, with flags verified against v3.11.x rather than remembered:
  `-disable-unsigned-templates`, `-no-interactsh` and `-disable-update-check` passed
  explicitly because they default to unsafe; `-code`, `-headless`,
  `-allow-local-file-access`, `-follow-redirects`, `-dashboard` and `-proxy` never passed.
  Templates must be supplied locally and their provenance is recorded, pinned to a commit
  where the directory is a git checkout.
- ZAP, run one-shot with a private home inside the run's workspace. Passive mode requires
  the verification profile; active mode sends attack payloads and requires intrusive. A
  passive run claims no injection coverage.
- Semgrep and opengrep behind one integration — the fork shares the CLI and JSON document,
  so supporting both cost a name in a list. opengrep is preferred on evidence: Semgrep's
  metrics default to AUTO and its registry rules are licensed for internal use only.
  Registry rule identifiers are refused; `--metrics=off` is always passed.
- Secret-bearing engine fields are never imported: Nuclei's `request`, `response` and
  `curl-command`, and Semgrep's matched source lines. Everything imported is bounded,
  stripped of control characters and passed through the run's redactor.
- An `engines` ledger dimension, an `engines` section in the JSON report and SARIF run
  properties, per-finding engine provenance, and `appsec doctor` reporting each engine's
  version, path and what it would unlock — without installing anything.
- Coverage is earned by what ran. A class leaves `classesNotAssessed` only when an engine
  completed and reported it covered, and even then it stays listed, qualified with the
  engine, version and corpus.
- An adversarial fake-engine suite: engines that hang, fork a surviving grandchild, flood
  stdout, hold a pipe open, crash silently, emit malformed JSON and receive hostile
  arguments containing shell metacharacters.
- Integration tests against the real Nuclei, ZAP and Semgrep/opengrep that skip by name
  when the binary is absent, plus a manual `engine-integration` CI job that installs a
  pinned Nuclei and fails if its test skips. Ordinary CI installs no engine and stays
  deterministic.
- `engines.nuclei.allowUnsignedTemplates`, and a corpus inspection that refuses a template
  directory Nuclei would execute nothing from.
- The terminal summary now states each engine's status and the number of observed external
  results, separately from the confirmed and suspected counts.

### Corrected — M4

- `appsec doctor` previously reported engines as "not implemented yet" and listed them by
  PATH presence alone. It now resolves each executable, asks its version, and says whether
  it is enabled — presence on PATH says a file exists, not that it runs.
- Engine rows were excluded from the headline counters, so a run in which all three engines
  failed printed `blocked: 0`. An engine run is assessment work against the target, and a
  failed one is blocked work: the summary that omits it reads cleaner than the run was.
- `-disable-unsigned-templates` was passed unconditionally. Because an operator's own
  templates are unsigned, that combination meant Nuclei would exclude the whole corpus,
  exit `0`, and produce a completed scan reporting no findings after executing no security
  logic — the precise failure this milestone exists to prevent, caused by a hardening
  measure. The corpus is now inspected before the process starts, an empty or entirely
  unsigned one is refused with an explanation, and a waived signature check is recorded in
  provenance and limitations rather than reported as an enforced control.
- Imported findings carried an empty `id`, which would collapse every external alert into
  one row for any consumer deduplicating on it. They now carry a stable identity derived
  from the engine, rule and location.
- The terminal printed only `findings: 0 confirmed, 0 suspected` after an engine run, so an
  operator whose engine reported a dozen criticals read the summary as "found nothing".
  Observed results are now stated — separately, because folding them into the findings
  total is the promotion this project refuses to perform.
- The CI check forbidding Semgrep registry rule packs matched the code that refuses them.
  A mention must now be annotated as a refusal; anything else still fails.

### Fixed — release gate

Six further defects, found by closing the validation gate's own pre-1.0 list. Two were
worse than anything in the original seven.

- **`assessment.excludeOperations` failed open.** The control that says "never send this
  request" was matched against the specification-relative operation id, while an operator
  reads the running application and writes the path it is served at. Against any document
  with a `servers` base path the exclusion silently did not match, and the operation was
  exercised. `model.Operation.MatchesID` now accepts both spellings and is used by the
  operation planner, the ownership planner and the resource-fixture allowlist. An
  end-to-end test asserts that no request reaches an excluded operation.
- **opengrep could never run.** It rejects `--metrics` — it removed telemetry rather than
  making it configurable — and has no `--output`, `--disable-version-check`, `--quiet`,
  `--timeout` or `--max-target-bytes`. Every run with the preferred SAST engine exited 2
  with `unknown option '--metrics'`. The two engines now get different argument vectors,
  opengrep's verified against its own `scan --help`.
- **ZAP could never be detected.** Its version probe was given an empty environment, and
  `zap.sh` needs `JAVA_HOME` and `PATH` to locate a JVM; it exited 1 and AppSec reported
  ZAP as not installed. The probe now receives the same environment the engine declares for
  its scan, so detection and execution cannot drift.
- **ZAP reported the JVM's version as its own** — `zap.sh` prints `Found Java version
  21.0.2` before `2.17.0`, and the parser took the first version-shaped token. Only a line
  containing nothing but a version now counts.
- **Rule ids carried the operator's local paths.** Both SAST engines rename a rule loaded
  from a local file to include that file's path, so a rule id embedded the operator's
  directory layout and changed between runs whenever the rules directory was temporary,
  breaking deduplication and reproducibility. `--no-rewrite-rule-ids` is now passed to both.
- **Source analysis required the `verification` profile** while making no request to the
  target at all, so the safest engine was unavailable at the safest profile. It requires
  `discovery`.

### Added — M6: evaluation hardening

- `evals/reference_test.go`: assessment of a real, running application, asserting six
  invariants that hold whatever the application is — every operation produces exactly one
  ledger row; every non-executed row carries a valid cause and an operator-facing reason;
  confirmed findings carry evidence and observed findings stay unassessed; two runs produce
  an identical ledger and identical finding identities; the headline counters and the
  terminal agree with the ledger; and a run that executed nothing says so. It skips without
  `APPSEC_REFERENCE_TARGET`, so `go test ./...` never depends on a running service.
- `.github/workflows/reference-apps.yml`: boots both reference applications weekly and on
  demand, assesses them, and fails if a run leaves artefacts in the working tree.
- **All three engines now run against real binaries** — Nuclei v3.11.1, opengrep v1.29.0,
  ZAP 2.17.0 — closing the validation gap M4 shipped with. Two of the three integrations
  were broken; neither failure was reachable from a fixture.
- Failed components are stated in the terminal summary, not only in stderr as they happen
  and in the JSON afterwards. A component that failed did not assess what it was there to
  assess, and by the end of a run its stderr line has scrolled past.

### Changed — repositioned (ADR-0017)

The product validation gate measured this project against two live reference applications,
a real Nuclei binary and a refreshed ecosystem review, and the thesis's own priority order
did not survive. No code was removed; the claims and the build order changed.

- **The coverage ledger is the lead capability.** On a live `nestjs-api`: 84 operations, 10
  executed, with a machine-readable cause for each of the other 74. Nothing else found in
  the 2026 ecosystem review implements a per-endpoint tested/blocked/untested account.
- **Native authorization checking is a contributor rather than the headline.**
  [Hadrian](https://github.com/praetorian-inc/hadrian) (Apache-2.0) now ships BOLA *and*
  BFLA/roles, mutation verification by state observation, dynamic fixture creation and
  REST/GraphQL/gRPC — including two capabilities this project had deferred to future
  milestones.
- **Oracle derivation moves from priority 1 to priority 3** in the product thesis. Measured
  against a running application it changed the operations actually tested from 11 to 11,
  because the specification was already accurate. It is retained because it is genuinely
  unoccupied, and demoted because its value has not yet been demonstrated where a
  specification is silent or wrong outside synthetic fixtures.
- **M6 is evaluation hardening, not a new security dimension.** Seven defects in two days
  of real-application use, none findable from the 82-scenario corpus that was passing
  throughout. Tenancy and roles move to "further out, contested ground".
- README, product thesis, roadmap, `appsec --help` and the roadmap's stop conditions all
  updated. The stop conditions were pre-committed and both were approached; the roadmap now
  records exactly how each resolved rather than quietly restating them.

### Corrected — product validation gate

Found by running the real Nuclei v3.11.1 and a live `laravel-api` instance, none by review.

- **Adapter facts never matched a real specification.** OpenAPI paths are relative to
  `servers[].url`, so a document declaring `servers: [{url: ".../api"}]` spells a route
  `/activity-logs` while a framework adapter reading the routing table spells it
  `/api/activity-logs`. `Operation.ID` is built from the relative path, so all 40 adapter
  facts about the reference application missed, the entire documented surface was reported
  as undocumented, and M5 re-added all 40 as "adapter-discovered" — inflating the surface
  from 38 to 78 with duplicates of routes already in it. `Operation.AbsolutePath()` is now
  matched in both the adapter and discovery merges: 40 bogus undocumented routes became 3
  genuine ones.
- **Nuclei's `extracted-results` was imported as evidence.** Against the reference
  application the stock `missing-cookie-samesite-strict` template extracted the whole
  `Set-Cookie` header, including a live `api_session` value. It was imported on the belief
  that the caller's redactor would clean it; the redactor can only remove credentials this
  assessment registered, never a secret belonging to the target. Nothing leaked, because
  the field was discarded before persistence — one well-meaning change away from a leak.
  It is now refused like `request`, `response` and `curl-command`, and the matcher name is
  imported instead.
- **The terminal said nothing about an identity the target rejected.** With an expired
  token the JSON report was correct — liveness `bad`, the canary's failing status,
  dependent results withdrawn — while the terminal printed the same counts as a healthy run
  and exited zero. That is a false-assurance path in this tool's own output.
- `TestDoctorReportsMissingEnginesWithoutFailing` depended on the ambient `PATH`, so it
  passed only on machines without an engine installed — including, backwards, breaking on
  any machine where the repository's own engine-integration job had run.
- **The cross-owner check produced fourteen confirmed high false positives against a real
  application.** An ownership fixture with no explicit operation allowlist applied to every
  operation it could bind, and an operation with no path parameters binds trivially — so a
  device-token fixture was applied to `GET /api/health/liveness`, `GET /api/enums`,
  `GET /api/roles` and eleven others. Two identities receive identical bodies from a health
  endpoint, as they must, and each was reported as "a resource is readable by an identity
  that does not own it", confirmed, high, exit 1. A fixture now applies only where it
  addresses an object: the operation must have at least one required path parameter and the
  fixture must supply all of them. The same run afterwards: no findings, exit 0, one
  boundary checked — the real one.
- **`appsec scan http://localhost:3000` aborted against a running target.** `localhost`
  resolves to `::1` and `127.0.0.1`, most Node development servers bind IPv4 only, and the
  dialer scope-checked every resolved address and then dialled only the first. Each
  authorized address is now tried in turn, sequentially; a single denied address still
  refuses the request before any dial.
- **An external engine wrote into the operator's working directory.** An engine's
  environment is built from nothing, so it has no `HOME`, and Nuclei responds by creating a
  `.nuclei-config` tree wherever it was started. A scan is contained by its workspace, but
  the version probe that runs first had no working directory at all, so `appsec doctor` and
  every scan left that tree in the directory the operator ran from. Version probes now run
  in a scratch directory that is removed afterwards.

### Validated — M4 real-engine gap closed for Nuclei

- `TestNucleiFindsAPlantedMarker` now runs against the real Nuclei v3.11.1 rather than
  skipping. The shipped binary accepts the argument vector this repository builds, and its
  real JSONL output parses into the observations the normalizer expects.

### Added — M5: surface beyond the specification

- `internal/discovery`: undocumented surface from four artefacts the application publishes
  about itself — RFC 8288 `Link` headers on the target's own root response, `robots.txt`,
  path literals in the same-origin JavaScript that root document references, and five
  standardized metadata documents. Every path outside the specification becomes one ledger
  row: dimension `path`, disposition `untested`, cause `not_in_specification`, counted in
  the headline untested figure.
- `model.PathCandidate`, a type smaller than `Operation`, carrying a path, provenance and a
  method *only when a source established one*. A discovered string never becomes a `GET`.
- `scope.Origin`, so discovery answers "is this the target's own origin?" with the same
  normalization the allowlist uses. Scope may authorize several hosts; a link on the target
  is not authorization to visit one of them.
- Provenance-aware merging: one route named by the specification, an adapter and a bundle
  is one surface item with three sources. Concrete URLs corroborate templated operations
  segment-wise, so `/api/users/42` confirms `GET /api/users/{id}` instead of being reported
  as an undocumented route.
- Operations a framework adapter reports that the specification omits are now assessed,
  under `discovery.surface.assessAdapterDiscovered`. M3 recorded them and deferred them to
  a milestone with its own safety questions; the questions have answers, because the method
  comes from the routing table and the expectation from the same adapter.
- Budgets on requests, bytes, scripts and candidates, at four levels. Incompleteness
  propagates from every level to the result, so a truncated pass can never report itself
  as a finished one.
- Discovered URLs keep their path and nothing else. The query and fragment are dropped at
  normalization rather than filtered by a list of parameter names, so a session token or a
  signed parameter in a bundle cannot reach the report.
- A `discovery` section in the JSON report and a terminal block distinguishing declared,
  adapter-only and discovered surface. SARIF gains discovered paths as coverage rows only:
  an undocumented route is inventory, not a vulnerability, and is not reported as a result.
- An adversarial discovery suite: hostile `Link` headers, multi-megabyte bundles under a
  wall-clock deadline, candidate explosions, malformed robots.txt, off-origin links and
  scripts, cloud-metadata references, credential-bearing URLs, redirect chains and a
  fixture whose every page links onward.

### Not added, deliberately

- No crawler. Discovery reads one page and the scripts that page names, and never fetches
  anything it discovered. No anchors, forms, iframes, sitemap, source maps, recursion,
  queue, depth setting or wordlist — and no configuration that could express one.
- No completeness percentage. There is no denominator, and inventing one would be this
  project's own thesis failing about its own coverage.
- No security expectation derived from a path name. `/admin` is a string and
  `Disallow: /admin` is a request to search engines.

### Corrected — M5

- `assurance.surfaceCompleteness` stated flatly that undocumented routes "were not
  discovered, are not counted here, and were not tested". After a pass that finds nine of
  them, that is a report contradicting its own contents. It now reflects what the run
  actually did, including whether discovery ran at all.
- The `Link` parser scanned greedily to the next `>`, so a malformed member swallowed the
  valid one after it: `<not-a-link; rel=x, </good>; rel="next"` yielded one bogus link and
  lost `/good`. A URI-Reference contains no `<`, `>`, whitespace, quote or comma, so the
  scan now stops at the first character that cannot appear in one.
- A per-source truncation marked the source truncated but left the whole result
  "complete". A limit reached anywhere means there was more to find, and the result now
  says so.
- `Limits.MaxScripts` normalized with `< 0` rather than `<= 0`, so the zero value fetched
  no scripts while still reporting that the JavaScript source had run.

### Corrected — stale documentation

- The README claimed "One identity at a time… comparing one against another — BOLA, IDOR,
  cross-tenant reads — is the next milestone", which M2 shipped. The bullet contradicted
  another three lines above it and has been removed.
- ADR-0002 ranks framework-native introspection first. It now points at ADR-0014, which
  changed that default on evidence, so a reader of ADR-0002 alone is not misled.

### Corrected — M3

- The M3 acceptance criteria named `artisan` and a TypeScript probe. Both execute the
  inspected repository's code and both require installing dependencies first, which is
  itself code execution: `laravel-api`'s `composer.json` runs `@php artisan
  package:discover` on `post-autoload-dump`, and `nestjs-api/src/main.ts` calls
  `startTelemetry()` at import time. Framework-native extraction is now gated behind an
  explicit trust mode and M3 ships the static tier only. The milestone is marked partial
  rather than claiming a tier it does not implement.

### Corrected

- The M2 acceptance criterion "owner `200` + other `404` is a **proven** denial" was not
  sufficient and has been revised in the roadmap with the evidence. A dead non-owner
  credential, or a resource deleted between the two requests, produces the same pair with
  no access control involved. Verified denials now additionally require both identities to
  be live and an owner re-check after the probe. Removing the re-check makes a
  disappearing fixture report as a verified denial, and the test asserting that is in the
  suite.
- Executed and blocked counts now include cross-owner work. Filtering them to the
  operation dimension alone produced a run that reported two confirmed findings underneath
  the sentence "this assessment executed no checks", which is precisely the contradiction
  the assurance statement exists to prevent.

### Security hardening found by adversarial review of M2

- Refuse to treat a truncated body as resource-identity evidence. Two responses whose
  captured prefixes agree may diverge in the part that was cut, so a prefix match is not
  proof that they describe the same resource.
- Refuse to confirm on a cached owner or cross-owner response, which an intermediary may
  have replayed from the other identity's request.

### Changed

- Adopted the project's final identity: product **Application Security Framework**,
  short name **AppSec Framework**, CLI `appsec`, configuration `appsec.yaml`, runtime
  state `.appsec/`. This reverses the unreleased bootstrap name *Assay*; see
  [ADR-0011](docs/adr/0011-product-identity-application-security-framework.md). Nothing
  had been released under the former name, so no compatibility alias is provided.

### Security hardening found by adversarial review

Each of these was a real defect in the first implementation, found by reviewing the code
rather than the design.

- Refuse YAML alias bombs before parsing: a 426-byte target-supplied document expanded to
  hundreds of millions of nodes and wedged the scanner indefinitely.
- Never propagate parser errors verbatim — the YAML parser echoes a snippet of the
  offending document, ANSI escapes included, straight to the operator's terminal.
- Decide loopback from a parsed address, not a string prefix: `127.0.0.1.nip.io` silently
  enabled private addressing for an entire run.
- Guard the scope policy's out-of-scope host set with a mutex; it is consulted from every
  assessment goroutine and an unsynchronised map is a process-killing concurrent write.
- Stop a target reclassifying its own success as a denial: a response carrying both a
  denial message and substantive content is now `indeterminate`, which blocks the row,
  instead of `denied`, which read as a pass.
- Format numeric error codes correctly — trailing-zero trimming turned `100` into `1` and
  broke every configured mapping.
- Emit a blocked ledger row for every planned item abandoned on cancellation, so a
  cancelled run cannot look cleaner than a completed one.
- Move request pacing into the HTTP client; limiting once per check exceeded the
  configured rate by roughly five times.
- Stop recording a catch-all discriminator as passed when no baseline was established, and
  lower confidence when it could not be.
- Persist captured evidence: findings referenced evidence that was never written.
- Fail the build on suspected high-severity findings, since no finding can reach
  `confirmed` without credentials.
- Discard a trailing margin from truncated bodies, so a secret straddling the capture
  limit cannot survive redaction as a readable prefix.
- Learn credentials from every field of an authentication header rather than guessing
  where a scheme prefix ends.
- Create the parent directory before the symlink containment check, which was otherwise
  skipped for any path whose parent did not yet exist.
- Refuse a connection whose remote address cannot be verified.

### Known limitations

The limits of this release are stated once, in
[docs/releases/v0.1.0.md](docs/releases/v0.1.0.md#current-limitations).
