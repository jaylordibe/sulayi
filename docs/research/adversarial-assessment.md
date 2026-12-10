# Adversarial capability assessment and roadmap

Status: accepted 2026-12-11, written against commit `5590deb` (v0.2.1 plus documentation).
The phases are tracked in [roadmap.md](../roadmap.md), which stays the single source for what
is planned and its status. D1–D4 were fixed in v0.3.0; §3 S1 records how the fix differs from
the proposal.

**Method.** The repository was read, not run: every package under `internal/`, `adapters/`
and `evals/`, the ADRs, the threat model and the measurement record. Claims of what exists
cite `path:line` (FACT). A capability is called ABSENT only after searching for it; the terms
searched are stated. The defects in §2 were each re-checked by hand. Anything not established
is marked UNKNOWN. Standards are cited at the category level (OWASP WSTG 4.2 test
categories, OWASP API Security Top 10 2023, OWASP ASVS 5.0 chapters by name, CWE, PTES
phases); no claim of compliance is made or implied.

---

## 1. Verdict

Sulayi's **safety architecture and evidence discipline are already at the level a
professional would expect, and in places beyond it.**

- One HTTP client enforces scope at dial time, the safety guard, the request budget, pacing,
  origin-bound credentials and a request log that fails closed
  ([ADR-0019](../adr/0019-safety-enforced-at-the-http-client.md),
  `internal/httpx/httpx.go:255-340`, `:612-614`).
- Payload impact classes are recognised in the request bytes and enforced in the client
  (`internal/payload/payload.go:120-167`, `internal/httpx/guard.go:339-359`).
- Confirmation requires an authenticated control, material equivalence and a repeat
  (`internal/check/authrequired.go:346-459`, `internal/check/shape.go:159-196`).
- The coverage ledger refuses to call unexecuted work clean (`internal/engine/engine.go:807-827`).

That foundation is the hard part, and it is the right foundation for an adversarial tool.

Its **offensive reach is narrow**, and the limit is structural, not a missing check here and
there:

1. **The surface model has no request bodies.** The OpenAPI parser keeps no `requestBody`,
   no parameter schemas and no security schemes (`internal/openapi/openapi.go:137-157`;
   `internal/model/model.go:226-257`). Every capability that needs a valid write — mass
   assignment, body injection, uploads, vertical privilege escalation, business flows, race
   conditions — is blocked on this one gap. On a real Laravel API (481 operations) it left
   229 operations untestable for injection.
2. **There is no notion of a sequence.** Apart from the record lifecycle (create → probe →
   delete, `internal/record/record.go`), every check is one operation at a time. Session
   management, business logic, races and multi-step authorization all need ordered steps with
   captured state.
3. **There is no notion of a tenant.** Isolation is modelled per identity and owner only
   (searched `tenant|organi[sz]ation|org`: comments and the not-assessed list only).

The recommendation is therefore not a long list of new checks. It is **three foundations**
(a surface model with bodies, request synthesis, and scenarios), then the checks that
become possible on them, each gated to the profile its impact deserves, each with paired
fixtures and a measured false-positive rate — the discipline the project already has.

What Sulayi should **not** become: a payload-spraying scanner. Breadth without an oracle is
the failure mode the project exists to avoid. Every proposal below names its oracle.

---

## 2. Defects found in what exists (fix first)

These are wrong today, independent of new capability. Each was re-checked by hand.

| # | Defect | Evidence | Impact | Priority |
|---|---|---|---|---|
| D1 | `target.disposable` is a property of the config file, not of an origin. A config that declares staging disposable, run as `sulayi attack https://prod.example --profile aggressive --yes`, is accepted; the URL argument overrides `target.baseURL` | `internal/config/config.go:696-699`; `internal/cli/attack.go:179-181` | Aggressive testing reaches an origin nobody declared disposable. The safety model's core promise. | **P0** |
| D2 | Under `aggressive`, the missing-authentication check sends the operation's own unsafe method as the primary identity as its control request, with no fixture, grant or restoration | `internal/check/authrequired.go:840`; `internal/model/model.go:182-187` | A real authenticated DELETE/POST per operation, destroying test data that later checks depend on, silently. | **P0** |
| D3 | No backoff on 429 / `Retry-After`, no circuit breaker on 5xx or latency, no external stop | searched `429\|Retry-After\|backoff\|circuit\|kill.?switch`; `internal/outcome/outcome.go:228-230` only classifies | A degrading target keeps being hit until the budget is spent; rate-limited rows silently replace results. | **P0** |
| D4 | Path-item-level `parameters` in OpenAPI are dropped (the loop skips non-method keys) | `internal/openapi/openapi.go:213-218` | Shared query and header parameters vanish from the surface. | **P0** |
| D5 | The ledger's undocumented-path rows are computed before the crawler and browser add operations, and never recomputed | `internal/cli/attack.go:404-405` vs `:506`, `internal/cli/browse.go:135` | A path both "untested, not in specification" and an operation in the same report. | P1 |
| D6 | A Swagger 2.0 or unparsable document at a well-known path aborts the run even when other sources could supply the surface; the comment claiming it is recorded as blocked coverage is false | `internal/openapi/openapi.go:60-63,185-187`; `internal/cli/attack.go:836-845` | Whole run lost to one guessed path. | P1 |
| D7 | Finding identity is `checkID:operationID`; identity and parameter are not part of it (also the SARIF fingerprint) | `internal/engine/engine.go:766`; `internal/report/sarif.go:191-193` | Two different findings collapse; CI deduplication and `verify` can address the wrong one. | P1 |
| D8 | SARIF emits suspected findings as `kind: "open"` with `level` error/warning; SARIF 2.1.0 requires level `none` when kind is not `fail` | `internal/report/sarif.go:180-188` | Consumers may reject or mis-rank results. | P1 |
| D9 | `classesNotAssessed` is a hand-picked list of 12; command injection, XXE, SSRF payloads, uploads, session management, security headers and more are never named as not assessed | `internal/engine/engine.go:786-801` | The report is silent about whole classes — false assurance by omission (threat T-15). | P1 |
| D10 | Cross-owner DELETE can never confirm: the owner's after-read is not-found, which is classed indeterminate | `internal/check/crossowner_mutate.go:118-129` | The most damaging BOLA variant is structurally unconfirmable. | P1 |
| D11 | Cookies are captured only at sign-in; rotating session or XSRF cookies on later responses are ignored | `internal/identity/login.go` (`collectCookies` only from `signIn`) | Laravel-style rotating XSRF sessions look expired; re-auth burns budget, results withdrawn. | P1 |
| D12 | Restoration after a cross-owner write re-sends the operation's method with only the changed fields; for PUT that can blank the rest | `internal/check/crossowner_mutate.go:271` | Fixture corrupted by the restore itself. | P1 |
| D13 | `allowPrivateAddresses` is global: once on for a loopback target, any in-scope public host may resolve to RFC1918 | `internal/scope/scope.go:90-97,219-229` | DNS rebinding into the operator's network through an in-scope name. | P2 |
| D14 | Evidence hashing includes `ElapsedMS`, and header values are re-sorted (losing `Set-Cookie` order) | `internal/store/store.go:194-227,369-381` | Content addressing rarely deduplicates; evidence differs from what was received. | P2 |
| D15 | Laravel adapter does not match `Route::resource` / `apiResource` and emits no limitation for them | `adapters/laravel/extract.go:49` (searched `resource`) | The most common Laravel route form is invisible to the adapter. | P2 |
| D16 | Blocked GET SQLi/SSTI under `safe` is explained as "could change or destroy data" | `internal/engine/engine.go:468-485` | Wrong reason in the ledger. | P3 |

---

## 3. Improvements

Each entry: **Status** (with evidence) · **Gaps** · **Architecture** · **Risks** · **Approach**
· **Tests** · **Acceptance** · **Priority**. Priorities: P0 before anything else; P1 the next
release line; P2 after P1 is measured; P3 opportunistic.

### F1. Surface model with request bodies and types (foundation)

- **Status:** PARTIAL. Operations carry method, path template, `{name, in, required}`
  parameters and security requirement names (`internal/model/model.go:226-257`). No body
  schema, content types, parameter schema, security scheme definitions; `$ref` resolved only
  for `#/components/parameters` (`internal/openapi/openapi.go:368-405`). HAR, crawl and
  browser routes are not templated (`/users/42` stays concrete, `internal/discovery/har.go:141-169`).
- **Gaps:** API3 (property-level authorization), API7 (URL-typed parameters), uploads,
  injection in bodies — none can be addressed. WSTG INFO and APIT need typed inventory.
- **Architecture:** extend `model.Operation` with a `Body` (media types → schema) and
  `Parameter.Schema`, using a **small internal schema subset** (type, format, enum, required,
  properties, items, min/max, pattern, nullable, readOnly/writeOnly) — not a full JSON Schema
  engine. Parse `components.securitySchemes`. Resolve local `$ref` generally (one resolver,
  depth- and size-bounded, the existing limits). Template observed paths by segment
  classification (numeric, UUID, ULID, long hex) with the spec as the authority when present.
  `readOnly` / `writeOnly` become first-class: they are the oracle for mass assignment.
- **Risks:** parser attack surface (hostile documents): keep the existing caps
  (`openapi.go:36-58`) and apply them to the resolver. Over-templating merges distinct routes:
  templating only fills a gap the spec leaves.
- **Approach:** one ADR (schema subset and resolver), then parser, then model, then HAR/browser
  body capture (shape only, values redacted — they are evidence-grade data). Fixes D4 on the way.
- **Tests:** golden-file parse tests for 3.0 and 3.1 documents with nested `$ref`, cycles,
  `allOf`; hostile-document tests (alias bombs, deep refs) at the caps; templating property
  tests (`/users/42` and `/users/43` → one operation; `/users/me` stays literal).
- **Acceptance:** crAPI's and the startupreneurship-api specification parse with 100% of
  `requestBody` schemas retained; zero regressions in the existing parse corpus; parse time
  for a 16 MiB document under the existing 15 s cap.
- **Priority:** **P0** (everything in §3 marked "needs F1" waits on it).

### F2. Request synthesis (foundation)

- **Status:** ABSENT. Bodies exist only as operator-written `records[].create.body` and
  `mutation.values` (`internal/record/record.go:203-272`). `internal/check/mutation.go` compares
  before/after views; it does not generate input.
- **Gaps:** no valid baseline for any write, so no write-side test is possible without
  hand-written configuration per operation.
- **Architecture:** a `synth` package that builds a **valid** request for an operation from,
  in order of authority: operator values → values captured from Sulayi-created records and
  responses (IDs, foreign keys) → schema examples/defaults/enums → type-and-format generators.
  The output is a request plus a **baseline obligation**: a synthesized request is usable only
  after it has been sent once and accepted (2xx, or the operator's success signal). A request
  that cannot reach a successful baseline yields `blocked: no_valid_baseline`, never a finding.
- **Risks:** synthesized writes create real data → only on records Sulayi created, or under
  `aggressive` on a disposable target; every synthesized creation is registered for cleanup
  through the existing record machinery.
- **Approach:** ADR; build on the record lifecycle rather than beside it (one creation and
  cleanup path).
- **Tests:** a fixture app with nested objects, enums, formats and foreign keys; assert the
  baseline succeeds for ≥90% of its operations and every created object is removed.
- **Acceptance:** on crAPI, ≥80% of POST/PUT/PATCH operations reach a successful baseline;
  zero orphaned records after a run (verified by listing).
- **Priority:** **P0** (after F1).

### F3. Scenarios: ordered, stateful, multi-step tests (foundation)

- **Status:** ABSENT as a general mechanism (searched `scenario|workflow|sequence|state machine`).
  The record lifecycle is a fixed three-step sequence.
- **Gaps:** WSTG SESS and BUSL, API6, race conditions, logout invalidation, step skipping —
  all are sequences.
- **Architecture:** a **declarative** scenario: steps (operation + identity + synthesized or
  given body), captures (JSON pointer → variable), and **assertions as oracles** (an
  invariant that must hold, e.g. "step 3 as identity B is denied", "balance never negative",
  "step 4 without step 3 is refused"). The engine runs scenarios through the same client,
  guard, budget and log; a scenario's writes are registered grants under `standard` only when
  every target object is Sulayi-created, otherwise `aggressive`. Built-in scenario *templates*
  (logout invalidation, step skipping, replay) are instantiated per operation; business
  invariants are operator-declared, because no tool can infer a business rule.
- **Risks:** a configuration language grows into a programming language. Keep it to steps,
  captures and assertions — no loops, no conditionals, no scripting (YAGNI; revisit only with
  a real case).
- **Approach:** ADR; implement the record lifecycle on top of it so there is one sequencing
  mechanism, not two.
- **Tests:** scenario engine unit tests (capture, assertion, failure attribution); fixtures
  for a step-skip vulnerable/secure pair.
- **Acceptance:** the existing record lifecycle reimplemented as a scenario with every
  existing eval green; a declared invariant violation on a fixture is confirmed with evidence
  for each step.
- **Priority:** P1.

### S1. Operational safety: backoff, circuit breaker, stop file, disposable bound to origin

- **Status:** PARTIAL. Signals cancel and kill process groups (`internal/cli/root.go:88-108`,
  `internal/proc/procgroup_unix.go:15-23`); budgets and duration are enforced; restoration is
  detached and bounded. D1, D3 above.
- **Gaps:** reaction to target distress; an external stop for unattended runs (CI); binding
  disposability to an origin.
- **Architecture:** in `httpx`, a per-origin **health governor**: honour `Retry-After`,
  exponential backoff on 429/503, and a circuit breaker that stops the run (reason recorded,
  exit 4) when 5xx rate or latency crosses a threshold over a sliding window. A **stop file**
  (`.sulayi/STOP`, checked between requests) for operators and CI. `target.disposable`
  becomes a list of origins; aggressive requires the effective target origin to be in it,
  whatever the command line says.
- **Risks:** a too-sensitive breaker ends good runs; defaults conservative and reported.
- **Tests:** a fixture that returns 429 with `Retry-After: 2` (assert the wait); one that
  degrades to 503 (assert the stop and the reason); D1 regression (CLI URL not in the
  disposable list → refused even with `--yes`).
- **Acceptance:** no request sent before `Retry-After` elapses; a degraded fixture stops the
  run within the window; D1 test fails on today's code and passes after.
- **Priority:** **P0**.
- **As built (v0.3.0):** smaller than proposed. `target.disposable` stays a boolean and covers
  only the `target.baseURL` written in the same file; a different command-line URL loses it,
  so no configuration change was needed. The stop file was dropped: Ctrl-C and CI
  cancellation already deliver SIGINT/SIGTERM, which stop a run cleanly. The breaker is per
  origin: half of the last responses (minimum 20, window 50) failing stops all but fixture
  restoration to that origin.

### A1. Object-level authorization, writes and deletes (API1, WSTG ATHZ, CWE-639/284)

- **Status:** IMPLEMENTED for reads with confirmation by material equivalence
  (`internal/check/crossowner.go:154-394`); writes for hand-configured fixtures with
  owner-visible change as oracle and verified restore (`crossowner_mutate.go:35-313`).
  Created records are probed read-only (`internal/record/record.go:391-454`). D10, D12.
- **Gaps:** writes on Sulayi-created records; DELETE; ID-in-body BOLA (owner id in JSON).
- **Architecture:** with F2, generate write probes (PATCH/PUT with a synthesized change)
  against records Sulayi created for the purpose, under `standard` (they are Sulayi's own).
  DELETE oracle: create **two** records as the owner; the non-owner deletes one; the
  owner reads both. Confirmed only if the probed record is gone and the untouched control
  record remains, and the non-owner's DELETE returned success. Restore by re-creating is
  not needed: the record was disposable by construction.
- **Risks:** low — only Sulayi-created data is touched under `standard`.
- **Tests:** paired fixtures for PATCH and DELETE BOLA (vulnerable and owner-checked);
  restore-with-PUT regression for D12.
- **Acceptance:** crAPI's write-side BOLA entries in its ground truth confirmed; 0 false
  positives on the secure fixtures; 0 orphaned records.
- **Priority:** **P1** (needs F2).

### A2. Function-level authorization on writes, vertical escalation (API5, CWE-285)

- **Status:** IMPLEMENTED for GET only (`internal/engine/ownership.go:303-308`;
  `internal/check/crossrole.go:123-185`). Anonymous is not a cross-role subject.
- **Gaps:** an unprivileged role calling an admin write is the most common BFLA.
- **Architecture:** with F2 and `access.roles`, send the synthesized write as the disallowed
  role. Oracle: the effect is observable to the allowed role (the same owner-visible-change
  rule as A1), not the status code. Under `standard` only for operations whose target object
  is Sulayi-created; other admin writes need `aggressive`.
- **Risks:** admin writes on shared objects → `aggressive` only.
- **Tests:** paired fixtures (admin-only create guarded / not guarded).
- **Acceptance:** crAPI's BFLA ground-truth entries confirmed; 0 false positives.
- **Priority:** P1.

### A3. Cross-tenant isolation (WSTG ATHZ, CWE-284, "multi-tenant isolation")

- **Status:** ABSENT (searched `tenant|organi[sz]ation`).
- **Architecture:** `identities[].tenant` (a label, like `role`), and records created per
  tenant. Cross-tenant probes reuse A1/A2 with the probe subject chosen from another tenant;
  a separate ledger dimension so the report states tenant coverage explicitly. Also
  tenant-id-in-body/query substitution (the tenant key in a request swapped for another
  tenant's), which needs F1 to know where the key lives.
- **Risks:** none beyond A1.
- **Tests:** paired fixtures where ownership is per tenant (two users in tenant A may share;
  tenant B may not).
- **Acceptance:** a confirmed cross-tenant read and write on the vulnerable fixture; the
  report lists tenant pairs tested.
- **Priority:** P1 (high value for any B2B or school-style product).

### A4. Mass assignment and property-level authorization (API3, CWE-915, CWE-213)

- **Status:** ABSENT (searched `mass assignment|CWE-915`); named in the not-assessed list.
- **Architecture:** with F1/F2, on create and update send the valid body **plus** candidate
  privileged fields: every schema property marked `readOnly`, fields present in responses but
  absent from the request schema, and a small conventional list (`role`, `is_admin`,
  `owner_id`, `user_id`, tenant key) — names only, no guessing beyond that. Oracle: re-read
  the record; confirmed only if a submitted privileged value is now visible and differs from
  what a baseline write without it produced. Response-side (excessive data exposure): fields
  returned to an identity that the declared policy marks as another role's.
- **Risks:** writes → on Sulayi-created records under `standard`, others `aggressive`.
- **Tests:** Laravel-style `$guarded = []` vs `$fillable` fixture pair; a field reflected in the
  response but not persisted must not confirm.
- **Acceptance:** crAPI mass-assignment ground truth confirmed; 0 false positives on the
  echo-but-not-persisted fixture.
- **Priority:** **P1**.

### A5. Authentication and session management (API2, WSTG ATHN/SESS, CWE-613/384/287/307)

- **Status:** ABSENT as tests (searched `fixation|logout|revoc|expir|lockout`); auth routes
  are deliberately excluded from sweeps (`internal/model/model.go:966-985`). The identity
  machinery (login, CSRF, re-auth, canary) is strong (`internal/identity/*`).
- **Architecture:** scenario templates (F3) using an **extra, dedicated session** of a test
  identity, never the run's working session:
  - logout invalidation: sign in → sign out → reuse the old token/cookie (oracle: canary
    still succeeds);
  - session rotation on login (fixation): cookie value before and after sign-in;
  - token after password change (aggressive: changes a credential);
  - JWT handling when the session is a JWT: `alg:none`, stripped signature, signature from a
    different key, expired `exp` (oracle: canary succeeds with the forged token) — read-only
    GETs, so `safe`;
  - cookie attributes on the session cookie (passive, from the sign-in response);
  - login throttling and account enumeration: response and timing differential for existing
    vs non-existing accounts; repeated failures — `aggressive` only, against a dedicated
    sacrificial identity, because lockout is the expected secure behaviour.
- **Risks:** locking out the run's own identity → dedicated identity per scenario; lockout
  tests last in the run.
- **Tests:** paired fixtures per template (invalidating vs non-invalidating logout; JWT
  verifier vs `none`-accepting verifier).
- **Acceptance:** each template confirmed on its vulnerable fixture with 0 false positives on
  its secure one; crAPI JWT ground truth (if present: UNKNOWN until its expected file is
  extended) confirmed.
- **Priority:** P1 for logout invalidation and JWT; P2 for throttling and enumeration.

### I1. Injection in request bodies (WSTG INPV, CWE-89/79/1336, API8)

- **Status:** IMPLEMENTED for GET query/path only, with strong oracles
  (`internal/check/inject.go:73-96`; `internal/check/injection.go`). Headers, cookies and
  bodies never injected. The guard permits evaluating/query-altering payloads only on GET/HEAD
  (`internal/httpx/guard.go:339-359`).
- **Architecture:** reuse the existing checks unchanged; add body fields (JSON pointers from
  F1) as injection points, each against a synthesized valid baseline (F2). The guard rule
  becomes: non-inert payloads in a state-changing request only under `aggressive` (disposable
  target). Inert payloads (XSS marker, malformed value) in bodies are allowed wherever the
  write itself is permitted.
- **Risks:** a query-altering payload in an UPDATE's WHERE clause changes data broadly →
  `aggressive` only; budget per operation capped (fields × payload pairs).
- **Tests:** body-variant fixtures for each check, vulnerable and secure; guard tests that a
  query-altering body payload is refused under `standard`.
- **Acceptance:** each injection check confirmed in a body field on its fixture; the existing
  GET evals unchanged; 0 false positives.
- **Priority:** P1.

### I2. Further injection classes with reliable oracles

- **Status:** ABSENT (searched per class: time/error/UNION SQLi, NoSQL, command, SSRF, XXE,
  traversal, CRLF, stored/DOM XSS, LDAP, deserialization, prototype pollution, smuggling).
  Destructive SQL and delays are deliberately excluded (`internal/payload/payload.go:8-9`).
- **Architecture:** add a class **only with a deterministic oracle**, in this order:
  - **Path traversal** (CWE-22): known-content oracle against a file the application itself
    serves (its own `robots.txt` / an asset) through a parameter — no `/etc/passwd` guessing.
  - **NoSQL operator injection** (CWE-943): boolean pair, the SQLi discriminator reused with
    `{"$ne": …}`-style payloads in JSON bodies.
  - **Stored XSS** (CWE-79): marker written through a create (F2), then found unescaped in an
    HTML response of a read — confirmation by marker, the existing rule.
  - **SSRF** (CWE-918, API7): only with an **out-of-band oracle**: a Sulayi-run callback
    listener the target can reach (works for local/disposable targets; remote targets need an
    operator-provided listener). No blind "payload sent" findings.
  - **Time-based SQLi:** only as a second, independent discriminator for a suspected boolean
    result, with repeated measurements and a statistical test — never alone.
  - **Command injection, XXE, deserialization:** only through an out-of-band oracle as for
    SSRF; P3.
- **Risks:** SSRF payloads make the target fetch URLs → only Sulayi's own listener, never a
  third-party host; scope unchanged.
- **Tests:** paired fixtures per class; a listener test proving no request leaves for any
  host but the listener.
- **Acceptance:** per class, confirmed on its vulnerable fixture, 0 false positives on secure
  fixtures, and documented in `classesNotAssessed` qualifiers.
- **Priority:** P2 (traversal, NoSQL, stored XSS); P2 SSRF with listener; P3 the rest.

### I3. File upload and stored-file security (ASVS file handling, CWE-434/22/79)

- **Status:** ABSENT (searched `multipart|upload|filename=`).
- **Architecture:** with F1 (`format: binary` / `multipart/form-data`) and F2: upload of
  (a) an HTML/SVG file carrying the XSS marker, then fetch its served URL — confirmed if served
  inline as active content from the application's origin; (b) a filename with traversal
  segments — confirmed only if a read back resolves outside the expected location
  (known-content oracle); (c) cross-owner read of an uploaded file's URL (A1 applied to
  files); (d) content-type mismatch acceptance as an observation, not a finding.
- **Risks:** stored files persist → Sulayi-created, cleaned up through the record lifecycle;
  `aggressive` for (b).
- **Tests:** paired fixtures per variant.
- **Acceptance:** each variant confirmed on its fixture; 0 false positives; 0 files left.
- **Priority:** P2.

### B1. Business logic and race conditions (API6, WSTG BUSL, CWE-362/841)

- **Status:** ABSENT (searched `race|TOCTOU|replay|idempoten`).
- **Architecture:** on F3:
  - **step skipping / order** templates for operator-declared flows (call step N without
    N−1; oracle: the declared assertion);
  - **replay** of a one-time action (oracle: the effect applied twice);
  - **race**: send K identical requests as close together as the transport allows
    (HTTP/1.1 last-byte synchronisation; HTTP/2 single-packet when available) against an
    operator-declared limited action, then assert the invariant (e.g. redeemed once);
    `aggressive` only, budgeted, K small (default 10).
  - Business invariants are declared, not inferred; the roadmap's optional AI hypothesis
    generator is the right place for inference, proposing scenarios that the deterministic
    engine confirms or rejects.
- **Risks:** races are load-shaped → `aggressive`, disposable, budget, breaker (S1).
- **Tests:** fixture with a check-then-act coupon redemption (vulnerable) and a locked one
  (secure); assert the race confirms only the vulnerable one across 20 repetitions.
- **Acceptance:** race confirmed on the vulnerable fixture in ≥95% of runs, 0% on the secure
  one; every confirmation carries per-request timing evidence.
- **Priority:** P2.

### C1. Configuration and transport observations (API8, WSTG CONF/CRYP, CWE-16/693/614/1004)

- **Status:** PARTIAL: credentialed CORS and stack-trace disclosure only
  (`internal/check/injection.go:424-609`). Searched `HSTS|Content-Security-Policy|X-Frame-Options|HttpOnly|SameSite|TRACE|X-HTTP-Method-Override`: none.
- **Architecture:** passive checks on responses already captured (no extra requests):
  session-cookie attributes, HSTS on HTTPS origins, framing protection on HTML responses,
  `nosniff`, verbose server headers. Active but read-only: CORS `null` origin and
  prefix/suffix origin bypasses (extends the existing CORS check); method override headers
  on a GET-equivalent; documentation exposure (the OpenAPI document reachable anonymously is
  itself an observation when the operator declares docs private).
  Reported as **observations with Low/Info severity**, never findings, unless an exploit
  path is demonstrated (CORS with credentials already is).
- **Risks:** noise. Header absence on a JSON API is not a vulnerability; only report what
  applies to the response's content type.
- **Tests:** fixtures with and without each header; JSON-only responses produce no framing
  observation.
- **Acceptance:** 0 observations on a fixture that sets every control; each observation
  carries the response that shows it.
- **Priority:** P2.

### C2. Resource consumption (API4, CWE-770)

- **Status:** ABSENT; 429 classified only (`internal/outcome/outcome.go:228-230`).
- **Architecture:** with F1 types: page-size inflation on declared pagination parameters
  (oracle: returned item count exceeds a declared or observed maximum), and a bounded
  rate-limit probe on operator-named sensitive operations (login, OTP, password reset) under
  `aggressive` only.
- **Risks:** load → `aggressive`, breaker (S1), small fixed probe counts.
- **Tests:** fixtures with and without server-side page caps.
- **Acceptance:** confirmed on the uncapped fixture; 0 on the capped one.
- **Priority:** P2.

### D-1. Discovery and inventory (API9, WSTG INFO/APIT)

- **Status:** IMPLEMENTED for OpenAPI 3.x, well-known probing, Link/robots/JS, a GET crawler
  per identity, HAR, the headless browser and static adapters
  (`internal/discovery/*`, `internal/browser/*`, `adapters/*`). D4, D5, D6, D15.
- **Gaps:** Swagger 2.0; multiple specs (`/v1`, `/v2`); GraphQL; API version siblings;
  `Allow`/OPTIONS method inventory; forms' field names; JS chunks beyond the root's scripts.
- **Architecture:**
  - Swagger 2.0 via conversion to the internal model (it is still common in Laravel/Java
    ecosystems), not a second parser path — one model, two front ends.
  - Multiple documents merged by operation ID with provenance.
  - Version siblings: for each observed `/vN/` prefix, probe `/v(N±1)/` for the same route
    (GET only) — an inventory observation, not a finding.
  - OPTIONS per path template to read `Allow` (read-only), feeding the method inventory.
  - GraphQL: detect an endpoint, read introspection (a POST that is read-only by protocol —
    needs a **declared read-only POST** class in the guard, scoped to the exact query), map
    queries to operations. P3 unless a target needs it.
- **Risks:** a guard exception for POST is a new hole: exact-query grants only, never
  mutations.
- **Tests:** per source, fixture apps; the guard test that a GraphQL mutation is refused.
- **Acceptance:** D4–D6, D15 regression tests; version-sibling probe finds `/v1` on a fixture
  serving both; ledger has no route both untested-path and operation.
- **Priority:** D-fixes P0/P1; Swagger 2.0 P2; GraphQL P3.

### E1. Evidence, redaction and audit integrity (WSTG reporting, ASVS logging/data protection)

- **Status:** IMPLEMENTED: content-addressed redacted evidence, 0700/0600, atomic writes
  (`internal/store/store.go`); header, query, token-pattern and registered-secret redaction
  (`internal/redact/redact.go`); a complete request log that fails closed. Redaction by JSON
  key and PII are absent; no tamper evidence; no retention. D14.
- **Architecture:** redaction by JSON key (`password`, `token`, `secret`, `authorization`,
  card-number patterns with Luhn) on captured bodies; URL-safe base64 for registered secrets.
  A **hash chain** over `requests.jsonl` (each line carries the previous line's hash) and the
  run's final hash in `meta.json`, so a delivered engagement record is verifiable. `sulayi
  runs prune --older-than` for retention.
- **Risks:** over-redaction hides the evidence a finding needs: redact values, keep keys and
  shapes.
- **Tests:** redaction fixtures for each key class; a tampered-log test that verification
  detects; D14 regression.
- **Acceptance:** no registered secret or keyed value appears anywhere in a run directory
  (scanner test over all files); chain verification passes and detects a one-byte edit.
- **Priority:** P1 (JSON-key redaction is needed once bodies are captured by F1/F2); P2 chain.

### R1. Reproducibility, regression and CI

- **Status:** IMPLEMENTED: `sulayi verify <finding>` re-runs one recipe as a linked run with
  reproduced / fixed / inconclusive exit codes (`internal/cli/verify.go`); CI exit codes and a
  fail policy (`internal/cli/exit.go`, `internal/cli/persist.go:87-109`). Run comparison is
  ABSENT (searched `compare|diff|previousRun|regress`). D7, D8.
- **Architecture:** finding identity = check + operation + identity pair + injection point
  (D7). `sulayi diff <runA> <runB>` → new / fixed / persisting / no-longer-assessed (the
  last matters: a finding that disappears because coverage dropped is not fixed). A committed
  **baseline file** of accepted findings for CI, so the build fails only on new ones.
  `verify --all` to re-run every open finding before a release.
- **Tests:** diff fixtures across a fixed and an unfixed run; coverage-drop must report
  "no longer assessed", not "fixed".
- **Acceptance:** diff output matches ground truth on the fixtures; SARIF validates against
  the 2.1.0 schema (D8) in CI.
- **Priority:** P1.

### R2. Risk prioritisation and remediation

- **Status:** severity fixed per check, confidence separate, CWE/OWASP per check,
  remediation text per native check (`internal/check/*`). No CVSS (searched `cvss`).
- **Recommendation:** **do not compute CVSS automatically.** A score needs environmental and
  business context Sulayi does not have; an automatic one is an unsupported claim. Instead
  rank by what the evidence establishes: state (confirmed > suspected) × severity ×
  **exposure** (reachable anonymously > any signed-in user > a specific role) × **blast
  radius** (one record > any record > cross-tenant). Add per-finding remediation that names
  the control and where it belongs (policy/middleware/query scope), plus the `verify`
  command that proves the fix.
- **Tests:** ranking unit tests; every check has remediation text (a test that enumerates
  registered checks).
- **Acceptance:** report ordering deterministic and documented.
- **Priority:** P2.

### T1. One taxonomy as the single source (fixes D9)

- **Status:** CWE and OWASP strings are hard-coded per check; `assessedClasses` maps 3 checks
  (`internal/engine/engine.go:771-775`); `notableClasses` is a separate hand list.
- **Architecture:** one catalogue (Go table) of weakness classes, each with CWE, WSTG test
  IDs, API Top 10 item, ASVS chapter name, and which checks cover it in which positions.
  `classesNotAssessed`, the coverage qualifiers, the README's capability table and the
  docs' standards mapping are **generated** from it, with a test that fails when a registered
  check maps to no class.
- **Tests:** drift test (every check → class; every class → "covered by" or explicitly not).
- **Acceptance:** the report names every class in the catalogue as assessed, partly assessed
  (with positions) or not assessed.
- **Priority:** **P1** — it is what keeps every later capability honest.

### X1. Framework-independent coverage

- **Status:** the core is framework-neutral (`internal/model` imports only the standard
  library); adapters are optional, static and lexical (`adapters/laravel`, `adapters/nestjs`).
  Adapter trust is checked against the adapter's self-report *after* it ran
  (`internal/adapter/exec.go:162-199`).
- **Recommendation:** keep adapters optional hints; make the runtime paths (F1 templating,
  browser, HAR bodies) strong enough that a target with no specification and no adapter is
  still assessable. Fix D15. Decide the adapter trust question by **declaration before
  execution** (the configured trust mode selects which adapter binary or flag runs), not by
  self-report after.
- **Priority:** P2.

---

## 4. Standards coverage after the roadmap

| Area | OWASP API Top 10 2023 | WSTG 4.2 | Today | After P0+P1 |
|---|---|---|---|---|
| Object-level authorization | API1 | ATHZ | reads + configured writes | reads, writes, deletes, cross-tenant |
| Authentication | API2 | ATHN | missing-auth sweep | + JWT forgery, logout invalidation |
| Property-level authorization | API3 | ATHZ, BUSL | none | mass assignment, read-only fields |
| Resource consumption | API4 | BUSL | none | P2 |
| Function-level authorization | API5 | ATHZ | GET | + writes |
| Sensitive business flows | API6 | BUSL | none | declared scenarios (F3); P2 races |
| SSRF | API7 | INPV | none | P2 with listener |
| Misconfiguration | API8 | CONF, CRYP | CORS, stack traces | P2 passive observations |
| Inventory | API9 | INFO, APIT | spec + passive discovery | + path-level params, merged specs; P2 versions |
| Unsafe consumption | API10 | — | off-origin refs recorded | out of scope for a black-box tool; stated |

PTES mapping: pre-engagement → scope, disposable origins, profiles (S1); intelligence
gathering → discovery (F1, D-1); threat modelling → declared policy and scenarios (F3);
vulnerability analysis and exploitation → checks with oracles; post-exploitation →
deliberately **out of scope** (no pivoting, persistence or lateral movement — the tool's
authorization is one application); reporting → R1, R2, T1.

---

## 5. Roadmap

Ordered by dependency, then value. Each phase ends with a dated measurement entry
([ADR-0025](../adr/0025-mvp-measurement-method.md)) — no capability is claimed before it is
measured.

| Phase | Contents | Exit criterion |
|---|---|---|
| **0** | Measurement entry 4 (the browser fix, as the roadmap already requires) | Juice Shop reproducible across 3 runs |
| **P0 — safe to go deeper** | D1, D2, D3/S1 (backoff, breaker, stop file, disposable origins), D4 | Each defect's regression test fails on v0.2.1 and passes |
| **P1a — foundations** | F1 surface model with bodies, F2 request synthesis, T1 taxonomy, D5–D9, D11, D12, E1 JSON-key redaction | crAPI and startupreneurship-api: bodies retained, ≥80% valid baselines, 0 orphaned records |
| **P1b — authorization depth** | A1 writes and deletes, A2 writes, A3 tenants, A4 mass assignment, I1 body injection, R1 diff and baseline | crAPI ground truth extended to these classes; detection reported; 0 false positives on fixtures |
| **P1c — sessions** | F3 scenarios, A5 logout invalidation and JWT | Template fixtures green; measurement entry |
| **P2** | I2 (traversal, NoSQL, stored XSS, SSRF with listener), I3 uploads, B1 races and flows, C1, C2, R2, D-1 Swagger 2.0 and versions, E1 hash chain, X1, D13–D15 | Per class: confirmed on fixtures, 0 false positives, measured on a reference target |
| **P3** | GraphQL, OOB command injection / XXE, D16 | On demand |

**Ground truth.** crAPI and Juice Shop remain the measured targets. Extend crAPI's expected
file to the classes P1 adds (it is built to contain BOLA, BFLA, mass assignment, JWT and SSRF
weaknesses — the exact list to be written from its source before any run, as ADR-0025
requires). A second API-focused intentionally vulnerable target is worth adding once P1b
lands; which one is UNKNOWN until its licence and maintenance are checked as
[ecosystem.md](ecosystem.md) did for the engines.

**What stays true throughout:** `standard` remains the default and never writes outside
Sulayi-created records and declared fixtures; every new state-changing capability is
`aggressive`-only on a declared-disposable origin; every check ships with paired fixtures; a
class is never called assessed unless it executed.

---

## 6. Decisions for the maintainer

1. **Accept the three foundations (F1–F3) as the next architecture work**, ahead of new
   checks. They are the bulk of the effort and the reason the rest becomes possible.
2. **SSRF and other out-of-band classes need a callback listener.** For local and disposable
   targets Sulayi can run it; for remote targets it needs an operator-provided host. That is
   a product decision (a listener is a network service Sulayi starts).
3. **No automatic CVSS** (R2) — stated above; reversible if a consumer requires a score.
