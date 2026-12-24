![Sulayi — automated penetration testing](assets/branding/sulayi-cover.png)

<p align="center">
  <a href="https://github.com/jaylordibe/sulayi/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/jaylordibe/sulayi/actions/workflows/ci.yml/badge.svg"></a>
  <a href="go.mod"><img alt="Go version" src="https://img.shields.io/github/go-mod/go-version/jaylordibe/sulayi"></a>
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
</p>

**Sulayi — one CLI. Multiple proven security engines. Unified, verifiable results.**

**Sulayi is a local-first penetration testing tool for applications you own.** Point it at
your running app, give it test accounts, and it attacks the app the way an outsider would
— then reports only what it could verify, and states plainly what it did not test.

```bash
sulayi attack http://localhost:3000
```

It runs on your machine as a single binary, needs no account or cloud service, and enforces
its own safety rules in code: scope, impact, request budgets and an audit log of every
request it sends.

> [!IMPORTANT]
> **What Sulayi 1.0 tests natively:** authentication, object-level and function-level
> authorization across your test accounts and roles, and injection and misconfiguration in
> GET parameters, on applications with or without an OpenAPI document. Injection in request
> bodies is not tested. External engines add what they observe, kept apart from what Sulayi
> confirmed. See [Status](#status).

---

## Contents

- [Quick start](#quick-start)
- [Recommended setup](#recommended-setup)
- [How it works](#how-it-works)
- [Capabilities](#capabilities)
- [Usage](#usage)
- [Configuration](#configuration)
- [Safety](#safety)
- [Results and verification](#results-and-verification)
- [Status](#status)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

---

## Quick start

**Requirements:** Go at the version in [go.mod](go.mod) or newer, and a running application. An OpenAPI document
helps but is not required. Docker or Podman is needed only for the optional
[external engines](docs/engines/README.md).

```bash
go install github.com/jaylordibe/sulayi/cmd/sulayi@latest
```

This puts the binary in `$(go env GOPATH)/bin`, usually `~/go/bin`. If your shell then says
`command not found: sulayi`, add that directory to your `PATH`:

```bash
export PATH="$PATH:$(go env GOPATH)/bin"
```

Start your application, then:

```bash
sulayi attack http://localhost:3000
```

Sulayi looks for an OpenAPI document at common paths such as `/openapi.json`,
`/api/docs-json` and `/v3/api-docs`, and crawls your app's own pages either way. Point it
at a specification if it lives elsewhere, or at a browser recording of a single-page app —
or turn on its headless browser (`discovery.browser.enabled: true`), which uses the Chrome
or Chromium you have installed:

```bash
sulayi attack http://localhost:3000 --spec ./openapi.json
sulayi attack http://localhost:3000 --spec-url http://localhost:3000/docs/api.json
sulayi attack http://localhost:3000 --har ./app.har     # DevTools → Network → Save all as HAR
```

A real run against a small app whose admin endpoint forgot its authentication check:

```text
Sulayi assessment 20261118T170811Z-dbd055c8
  target:   http://127.0.0.1:62734
  profile:  standard
  surface:  5 operations from openapi-url
  oracle:   usable (declared)

  executed: 2
  blocked:  1
  untested: 2
  findings: 0 confirmed, 1 suspected
  requests: 16 of 1000

sulayi: policy threshold exceeded:
  - suspected high finding: Operation declared as requiring authentication is served
    without credentials (GET /api/admin/users)
```

The finding is *suspected*, not confirmed, because no test account was configured to
compare against. [Add identities](#identities) and the same defect can be confirmed.

> [!NOTE]
> The URL you pass **is the authorization you grant**. Sulayi contacts that origin and
> nothing else unless you widen scope in `sulayi.yaml`. Test only applications you own or
> are explicitly authorized in writing to test.

This is a first look, as an anonymous visitor. For an assessment you intend to rely on,
continue with the recommended setup.

---

## Recommended setup

**Describe your application in a `sulayi.yaml`, and assess it with test accounts.** From a
URL alone, Sulayi cannot know who owns which record, what each role may do, or which routes
are meant to be public. Once you declare that, it can test those rules, reach more of the
application, and confirm a missing-authentication finding that would otherwise stay
suspected.

| Use case | Target | Setup |
|---|---|---|
| **Quick local assessment** | an application on your machine | the [Quick start](#quick-start); no configuration |
| **Pre-production assessment** | an isolated, production-like environment with test data | `sulayi.yaml`, test accounts, the `standard` profile ([example](docs/assessment-guide.md#example-a-pre-production-assessment)) |
| **Authorized production audit** | a live application you have written permission to test | a separate configuration, the `safe` profile, a small request budget, coordinated with the people who run it ([example](docs/assessment-guide.md#example-a-production-audit)) |

Never use `aggressive` on production: it can change or destroy any data the target holds.

**1. Generate the configuration** in your application's repository, and keep credentials
and results out of git:

```bash
sulayi init
printf '%s\n' '.env.sulayi.local' '.sulayi/' >> .gitignore
```

**2. Describe the application.** A useful start is two test accounts and one kind of
record that is private to whoever created it. Adapt the paths and fields, and replace the
generated file with this or fill in its matching sections:

```yaml
apiVersion: sulayi/v1
target:
  baseURL: http://localhost:3000
identities:
  - id: alice
    role: customer
    authentication:
      type: login
      login:
        path: /api/auth/login
        body: { email: { env: ALICE_EMAIL }, password: { env: ALICE_PASSWORD } }
        session: { bearer: /accessToken }      # where the response holds the token
    liveness: { method: GET, path: /api/users/me }
  - id: bob
    role: customer
    authentication:
      type: login
      login:
        path: /api/auth/login
        body: { email: { env: BOB_EMAIL }, password: { env: BOB_PASSWORD } }
        session: { bearer: /accessToken }
    liveness: { method: GET, path: /api/users/me }
access:
  owned:
    - paths: ["/api/orders/*"]                 # an order belongs to its creator
records:                                       # created, tested, then deleted
  - type: order
    create:
      path: /api/orders
      body: { reference: { random: true }, quantity: { value: 1 } }
    id: /id
    delete: /api/orders/{id}
discovery:
  openAPIFile: ./openapi.json
```

Then add what applies to you: [roles and existing records](#configuration),
[source-assisted or browser discovery](docs/assessment-guide.md#6-give-it-the-surface), and
the [external engines](docs/assessment-guide.md#7-choose-external-engines-if-any) that
answer a question you have. More engines is not better coverage.

**3. Put the credentials** in `.env.sulayi.local`, using accounts made for testing:

```bash
ALICE_EMAIL=alice@example.test
ALICE_PASSWORD=change-me
BOB_EMAIL=bob@example.test
BOB_PASSWORD=change-me
```

**4. Check the setup, then run it:**

```bash
sulayi doctor --env .env.sulayi.local
sulayi attack --env .env.sulayi.local
```

**5. Read more than the findings.** A run that passes does not show that an application is
free of vulnerabilities. Check that every account signed in, then review what was blocked
or untested, the weakness classes nothing assessed, what external engines observed, and any
`CLEANUP INCOMPLETE` notice
([what to look at](docs/assessment-guide.md#read-the-result)).

**6. Fix, verify, and keep it running.** `sulayi verify <ref>` re-tests one finding after
a fix. Commit `sulayi.yaml`, which holds no credential values, and
[run it in CI](docs/ci.md) so that a broken access rule fails the build.

The [assessment guide](docs/assessment-guide.md) covers each step in full.

---

## How it works

```text
 target URL ──► discover ──► plan ──► attack ──► verify ──► report
                   │           │         │          │          │
            OpenAPI, adapters, │   every request    │  JSON, SARIF, HTML,
       HAR, crawl, browser │   through one      │    coverage ledger,
                               │   safety-enforcing │    request log
                               │   HTTP client      │
                 profile gate, scope,      authenticated control
                 request budget            requests, owner re-reads
```

1. **Discover.** The attack surface comes from whatever is available: an OpenAPI document,
   framework adapters (Laravel, NestJS) that read your source without executing it, a
   browser recording, a bounded crawl of your app as each test account, and — when you turn
   it on — a headless browser that records what your front end requests. None of them is
   required, and no source may guess an HTTP method.
2. **Plan.** Every operation is matched to the checks that apply to it. Anything that is
   not tested gets a ledger row saying why — no oracle, missing resource, safety policy,
   out of budget.
3. **Attack.** Requests go out through a single HTTP client that enforces scope, the
   safety profile, the request budget and credential binding on every request.
4. **Verify.** A response is not a finding. Sulayi repeats, compares and re-reads until a
   result is either proven or stays *suspected* with the reason it could not be proven.
5. **Report.** You get the findings, the evidence behind them, a ledger of what was and
   was not tested, and a log of every request sent.

---

## Capabilities

| Capability | Status |
|---|---|
| Missing authentication: endpoints declared protected but served anonymously | Implemented |
| Broken object-level authorization (BOLA/IDOR): reads and writes across two accounts | Implemented |
| Verification against an authenticated control request, with credential liveness checks | Implemented |
| Coverage ledger: tested, blocked and untested, with a machine-readable cause each | Implemented |
| Safety profiles, request budgets, interrupt handling and fixture restoration | Implemented |
| JSON, SARIF, Markdown and self-contained HTML reports, redacted evidence, request audit log | Implemented |
| A capability matrix: every weakness class, what can assess it and what did in this run | Implemented |
| A baseline: only findings an accepted earlier run did not report fail the build | Implemented |
| Transport security: deprecated TLS versions, and a certificate that does not verify or is expiring | Implemented — tested against local TLS servers |
| Framework adapters for Laravel and NestJS (static source reading) | Implemented |
| Undocumented surface hints from `Link`, `robots.txt` and the app's own JavaScript | Implemented (recorded, not tested) |
| External engines as digest-pinned containers, installed only on request: Trivy, Gitleaks, opengrep/Semgrep with your rules | Implemented — Trivy, Gitleaks, opengrep and Semgrep CE run against their pinned images |
| Nuclei, ZAP and Schemathesis through Sulayi's gateway, so their requests obey scope, the profile and the budget | All three run live through the gateway against crAPI: Nuclei, ZAP passive and active, and Schemathesis |
| Signing in through the app's own login: bearer token or cookie session (with CSRF), `--env` credentials files, roles, bounded re-authentication | Implemented — bearer logins are run against the Laravel Passport and NestJS JWT reference starters by the reference workflow; cookie sessions and CSRF are tested on local fixtures only |
| Testing across accounts and roles from records Sulayi creates and deletes itself, against declared ownership and role rules | Implemented — validated on both reference starters, and confirmed every planted cross-owner and cross-role defect it reached on crAPI and Juice Shop |
| Testing applications without an OpenAPI document: framework adapters, browser recordings (HAR, discovery only) and a bounded same-origin crawler, with a declared access policy as the oracle | Implemented — the crawler reads server-rendered links only |
| A headless browser for single-page applications, with no network of its own: every request a page makes goes through Sulayi's client, and none that changes state is sent | Implemented, off by default — negative tests against a real Chrome on every CI platform; on Juice Shop it reached three more planted entries and confirmed none of them ([entry 3](docs/evaluation/mvp-measurement.md)) |
| Injection and misconfiguration checks: boolean SQL injection, reflected XSS, template injection, open redirect, credentialed CORS, stack-trace disclosure — GET query and path parameters only | Implemented — validated on paired local fixtures |
| `sulayi report` and `sulayi verify <finding>`: re-running one finding from its recipe, with fresh sign-ins, as a new linked run | Implemented — validated on local fixtures; reproduced crAPI findings from their recipes |

---

## Usage

```bash
sulayi attack <url>        # assess an application
sulayi report              # print a run's findings with their refs
sulayi verify <finding> [url]  # re-run one finding's check (--run <id> picks the run)
sulayi engines             # list, status, install, update and use (roll back) external engines
sulayi init                # write a commented sulayi.yaml
sulayi doctor              # what is installed, configured and blocked; changes nothing
sulayi version             # version, Go toolchain and platform
```

`sulayi attack` flags:

| Flag | |
|---|---|
| `--profile` | `safe`, `standard` (default) or `aggressive` |
| `--spec <file>` | OpenAPI document on disk |
| `--spec-url <url>` | OpenAPI document served by the target |
| `--no-probe` | do not look for a specification at well-known paths |
| `-c, --config <file>` | configuration file (default `./sulayi.yaml` if present) |
| `-o, --output <dir>` | run output directory (default `.sulayi`) |
| `--env <file>` | credentials file of `NAME=value` lines; only names `sulayi.yaml` references are read |
| `--har <file>` | browser recording used only to find routes; nothing in it is replayed or stored |
| `--baseline <file>` | `report.json` of an accepted earlier run; findings it already had do not fail the policy ([Sulayi in CI](docs/ci.md)) |
| `--yes` | confirm `aggressive` where there is no terminal; changes nothing else |

### Exit codes

| Code | Meaning |
|---|---|
| `0` | ran; no policy threshold exceeded |
| `1` | findings exceeded the configured policy, even if the run also stopped early |
| `2` | invalid command line or configuration; nothing ran |
| `3` | executed no checks — establishes nothing |
| `4` | could not complete: target unreachable, interrupted, out of time or out of requests |
| `5` | internal error |

By default a run fails on any confirmed finding and on a suspected finding of high severity
or above. Suspected findings count on purpose: without test accounts nothing can be
confirmed, and a gate that passed a real authentication bypass would be worse than none.

---

## Configuration

This section explains the main settings one at a time; to put them together, follow the
[assessment guide](docs/assessment-guide.md). Run `sulayi init` for a short commented
`sulayi.yaml`; [`sulayi.example.yaml`](sulayi.example.yaml) shows every section. Everything
is optional except the target.

### Identities

Test accounts let Sulayi compare what an anonymous caller gets with what a legitimate user
gets — the only way a finding reaches *confirmed*. Sulayi signs in through your app's own
login and uses the session it issues:

```yaml
identities:
  - id: alice
    role: member                       # reported only; grants nothing
    authentication:
      type: login
      login:
        path: /api/auth/login          # a path on the target, never a URL
        body:
          identifier: { env: ALICE_EMAIL }
          password: { env: ALICE_PASSWORD }
        session:
          bearer: /accessToken         # JSON pointer to the token; or: cookies: true
    liveness:                          # strongly recommended
      method: GET
      path: /api/users/me
```

Keep the credentials in a git-ignored file and pass it with `--env`:

```bash
# .env.sulayi.local  (git-ignored)
ALICE_EMAIL=alice@example.test
ALICE_PASSWORD=…

sulayi attack http://localhost:3000 --env .env.sulayi.local
```

- **A credential never goes in `sulayi.yaml`** — it only accepts references, so it is safe
  to commit. There is no `--token` flag: process listings and shell history outlive the run.
- **The credentials file lends only what is used.** Only names `sulayi.yaml` references
  are read; values never enter the process environment; a file git tracks is refused.
  Passing your app's own `.env` is safe in that sense, though a dedicated file is clearer.
- **The login is the one request every profile sends**, exactly as configured and nothing
  else.
- **Expired sessions are recovered.** When the `liveness` canary answers 401 or 419, the
  identity signs in again — at most three times a run, and the request that failed is
  never replayed. Results from the dead interval are withdrawn, not trusted.
- For a cookie session, `csrf: { cookie: XSRF-TOKEN, header: X-XSRF-TOKEN }` sends the
  CSRF cookie back in a header, and a `preflight` GET can fetch it first.
- A static token works too: `type: bearer` (or `apiKey` with a `header`) and
  `credential: { env: NAME }` or `{ file: path }`.

Use dedicated, minimally privileged test accounts.

### Without a specification

Sulayi crawls your app — GET only, on its own origin, to a fixed depth — as an anonymous
visitor and as each test account, and can read a browser recording (`--har`) or a
framework adapter's routing table. It never submits a form, never runs your JavaScript, and
never requests a sign-out route.

For a single-page application, turn on the headless browser:

```yaml
discovery:
  browser:
    enabled: true          # uses your installed Chrome or Chromium; Sulayi never downloads one
```

It loads your pages as each account and follows the links that render, client-side routes
included, and records the requests your front end makes — with the names of their query
parameters, never the values. It has no network of its own: every request a page makes is
sent, or refused, by Sulayi's client under the same scope, budget and request log, and a
request that would change state is recorded and never sent, in every profile. It never
clicks, types or submits. An app that keeps its sign-in token in browser storage shows its
signed-out screens, though every request still carries the account's credential.

To make findings confirmable, say which routes should require authentication:

```yaml
access:
  protected: ["/api/**", "/dashboard"]     # * is one segment, a trailing ** any number
  public: ["/api/health", "/api/auth/**"]  # exceptions to the protected list
```

A declared policy states what should happen; a finding against it still has to be proven
by the usual verification. Without one, a route reachable only while signed in that serves
anonymous callers the same thing is reported as **suspected**, never confirmed.

### Owned resources

With two identities and a record one of them owns, Sulayi tests whether the other can
read or change it:

```yaml
resources:
  - id: order-alice
    type: order
    owner: alice
    crossOwnerAccess: denied           # required; "allowed" for shared records
    values:
      orderId: "abc123"                # fills /api/orders/{orderId}
    disposable: true                   # this exact record may be changed under `standard`
    mutation:                          # enables the write test
      values:
        status: "sulayi-marker"
```

A fixture applies only to operations that name the object, never to collections or health
endpoints. A write is confirmed only by the owner's own view changing, never by a `200`,
and the changed fields are restored afterwards.

### Records Sulayi creates, and roles

Instead of writing fixtures by hand, declare how to create a record. Sulayi creates one as
each identity, has the others try to read it, and deletes it afterwards, checking that it
is gone ([ADR-0022](docs/adr/0022-authorization-across-accounts-and-roles.md)):

```yaml
records:
  - type: device-token
    create:
      path: /api/device-tokens
      body:
        userId: { self: true }           # the creating identity's own id (liveness.self)
        token: { random: true }          # random per run
        appPlatform: { value: web }      # a literal
    id: /id                              # JSON pointer to the new record's id
    delete: /api/device-tokens/{id}

access:
  owned:                                 # records here belong to their creator
    - paths: ["/api/device-tokens/*"]
      reachableBy: [admin]               # roles that may reach anyone's, by design
  roles:                                 # reads only these roles may call
    - paths: ["/api/users", "/api/audit-logs/**"]
      allow: [admin]
```

An identity's own id comes from its canary: `liveness: { path: /api/users/me, self: /id }`.
When the specification declares the creation's request body, `body` may name only what the
schema cannot know, such as `userId: { self: true }`. The other required fields are
synthesized from the schema, and a body the application refuses names the synthesized fields
to set ([ADR-0029](docs/adr/0029-request-synthesis-and-observed-path-templates.md)).
A path no rule declares gets no conclusion. Under `standard`, the only state-changing
requests are each declared creation and the deletion of exactly what it created; `safe`
creates nothing. Every record is listed in the report, and one not removed is reported as
incomplete cleanup with its address. Routes are compared across roles with GET only.

### Injection and misconfiguration

Every GET operation's query and path parameters are tried with payloads from one closed
catalogue ([ADR-0023](docs/adr/0023-injection-and-misconfiguration-checks.md)). Each check
confirms only on an observation that cannot happen by chance: two independent SQL
true/false condition pairs steering the response, a unique tag returned unencoded in
HTML, `7*7919` rendered as `55433`, a `Location` naming a reserved `.invalid` host, an
arbitrary origin echoed with credentials allowed for a cookie session, or stack frames a
malformed value produced. `safe` sends only inert payloads; SQL conditions and template expressions need
`standard` and are sent only in reads, which the HTTP client enforces by recognising them
in the request. Request bodies are not tested yet, and the report says so.

### Checking a fix

Every finding carries a recipe: the check, the operation as it was assessed, and who and
what was involved, by id — never a credential. `sulayi report` prints a run's findings with
a short ref; `sulayi verify <ref>` re-runs that one check on that one operation with fresh
sign-ins and your current `sulayi.yaml`, as a new run linked to the original
([ADR-0024](docs/adr/0024-verify-a-finding-from-its-recipe.md)):

```
sulayi report                      # latest run, with refs
sulayi verify 336fb57dba64 --env .env.sulayi.local
```

The verdict is **reproduced** (exit 1), **fixed** (exit 0: the check ran and found
nothing), or **inconclusive** (exit 3: something kept it from running, such as an identity
that cannot sign in or a route that no longer answers). Inconclusive is never fixed.

---

## Safety

Every request passes through one HTTP client that makes the safety decision from the
request itself — never from a check's description of what it is about to send.

| Profile | Permits |
|---|---|
| `safe` | reconnaissance and read-only checks; nothing state-changing |
| `standard` (default) | also state-changing requests, but only the exact requests bound from fixtures declared `disposable`, changing only their configured fields; and the creation and deletion of each declared [record](#records-sulayi-creates-and-roles), the only `DELETE` it sends |
| `aggressive` | state-changing and destructive tests against any in-scope target |

**`aggressive` needs three things:** `target.disposable: true` in `sulayi.yaml`, which covers
only the `target.baseURL` written there and never a different URL given on the command line;
typing the target's exact origin at the prompt (`--yes` replaces only the prompt where there is no
terminal), and scope entries that each name one exact origin.

| Control | |
|---|---|
| Scope | An allowlist checked on the URL before any DNS lookup and on every resolved address at dial time. Redirects are never followed. Cloud metadata addresses are always denied. |
| Credentials | Sent only to the identity's own target origin, never to another in-scope host. |
| Limits | `assessment.maxRequests` (default 1,000) and `assessment.maxDurationMinutes` (default 30). |
| Target health | A 429 or 503 pauses every request to that origin for its `Retry-After` (at most 60 seconds), or for a backoff that doubles from one second. When half of an origin's last responses (at least 20, at most 50) are connection failures, gateway errors (502, 503, 504) or server errors spread across its routes, nothing more is sent to it except fixture restoration, and the run stops as aborted (exit 4), saying why. A route's first 500 counts and its repeats do not: one route answering bad input with a 500, as many applications do, is not the target falling over. |
| Interrupts | Ctrl-C stops the run and kills child processes; once the assessment has started, it still writes its report. A second Ctrl-C exits at once. |
| Restoration | After a write, restoring the fixture runs on its own bounded budget, outside the time limit. A restoration that fails or cannot be verified is reported as **CLEANUP INCOMPLETE**. It is attempted, never guaranteed. |
| Audit | Every request — sent, refused or failed — is a redacted line in `requests.jsonl`. |
| Redaction | Secrets are redacted at capture, before anything reaches disk. A mitigation, not a guarantee. |

A read-only method is assumed not to change state unless you list it in
`assessment.stateChangingOperations` (for example `GET /logout`).

External engines never open a connection of their own. They run in containers with no
network; the ones that test a running application reach it only through Sulayi's
gateway, which hands every request to the same client, and is stopped if its isolation is
not shown at the start of the run. Together they may use at most half of the request
budget, shared equally among the engines that run. See [External engines](docs/engines/README.md) and
[ADR-0030](docs/adr/0030-engines-in-containers-behind-sulayis-client.md).

---

## Results and verification

Each run writes one directory under `.sulayi/runs/`, created `0700` with files `0600`.
The `runs/` directory carries its own `.gitignore`, so evidence is never committed by
accident:

```text
.sulayi/runs/<run-id>/
  report.json       findings, evidence references and the coverage ledger
  report.sarif      SARIF 2.1.0 for code-scanning tools
  report.md         the same report as Markdown, for a job summary or a comment
  report.html       one page, no script, no external resource
  requests.jsonl    one redacted line per request
  evidence/         the exchanges behind each finding, content-addressed
  meta.json         what produced the run
  fingerprint.key   per-run key for correlating redacted values
```

**How a finding earns its state:**

- **Suspected** until verification succeeds. A single anonymous `200` is not proof:
  Sulayi fingerprints catch-all routes, error envelopes inside `2xx` bodies and cache hits,
  and repeats the request.
- **Confirmed** only when a live authenticated control matches materially — same outcome,
  status, content type and JSON shape, and no cache hit.
- **Cross-owner reads** need three requests: the owner reads, the other account probes, the
  owner reads again, so a record that vanished mid-test cannot pass as a denial. A read is
  confirmed only when the other account got *that* record.
- **A broken credential never produces a clean result.** An expired or rejected token
  becomes a blocked row and a named gap, never a pass.
- **External engine results are observations**, recorded verbatim and never promoted.

The ledger is the other half of the report. A run that tested a tenth of the surface and
found nothing is not a clean result, and Sulayi says so — with a cause for every operation
it did not test.

---

## Status

The latest release is [v1.0.0](docs/releases/v1.0.0.md). The configuration, report, run
directory and adapter contract are stable `v1` contracts: fields are added within a major
version, never removed or repurposed.

- **Evidence so far:** paired vulnerable and secure fixtures in the evaluation harness, two
  reference applications assessed in a weekly CI workflow, and a measurement against
  OWASP crAPI and OWASP Juice Shop at pinned versions, published as measured in
  [docs/evaluation/mvp-measurement.md](docs/evaluation/mvp-measurement.md). It found no
  false positive, but in 7 findings on two applications: too small a sample to claim a
  general false-positive rate. Detection depends on the surface Sulayi is given — every
  reachable planted defect was confirmed from crAPI's specification, while most of Juice
  Shop's were out of reach of a browser recording.
- **Platforms:** CI builds and tests on Linux, macOS and Windows. External engines need
  Docker or Podman. Their isolation has been shown live on Docker Desktop for macOS;
  Podman has not been run live. On any runtime, every run checks the isolation before an
  engine joins the gateway and stops if it does not hold
  ([docs/engines](docs/engines/README.md)). Nothing else in Sulayi needs a container runtime.
- **Maintenance:** how engine versions, databases and dependencies are kept current is in
  [docs/maintenance.md](docs/maintenance.md). Optional AI assistance will never be required.

Known limits today: injection is tested in GET query and path parameters only, never in
request bodies; cross-role comparison uses GET only; there is no tenancy testing, SSRF,
mass-assignment or client-side (DOM) testing; the headless browser never clicks or types,
so it finds only what a single-page app requests as its pages load; OAuth authorization flows, OIDC, MFA and browser login are not
supported; and an application whose `GET` endpoints change state is protected only as far
as you list them.

---

## Documentation

| | |
|---|---|
| [Assessment guide](docs/assessment-guide.md) | the recommended workflow, with pre-production and production examples |
| [Architecture](docs/architecture.md) | pipeline, packages and boundaries |
| [Threat model](docs/security/threat-model.md) | Sulayi's own attack surface, each control tied to a test |
| [Weakness classes](docs/coverage.md) | every class a report accounts for, its standards and the checks that assess it |
| [Architecture decisions](docs/adr/) | every consequential decision and the alternatives rejected |
| [External engines](docs/engines/README.md) | installing and running Trivy, Gitleaks, source analysis, Nuclei, ZAP and Schemathesis |
| [Running in CI](docs/ci.md) | exit codes, report files, baselines and a GitHub Actions example |
| [Writing an adapter](docs/adapters/contract.md) | the adapter contract, in any language |
| [Roadmap](docs/roadmap.md) | the phases to the MVP, what is done and what is next |
| [Changelog](CHANGELOG.md) | what changed |

## Contributing

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) first. `make check` runs
what CI runs, and `go test ./...` needs no network, database or external engine.

## Security

Report vulnerabilities in Sulayi itself privately through
[GitHub security advisories](https://github.com/jaylordibe/sulayi/security/advisories/new),
as described in [SECURITY.md](SECURITY.md).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Sulayi is not affiliated with
OWASP, Checkmarx, ProjectDiscovery, Semgrep Inc. or Praetorian; their names are used only
to identify their projects.
