# Assessing an application properly

`sulayi attack <url>` is a good first look. This guide is for the assessment you intend to
rely on: one described in a `sulayi.yaml`, run with test accounts, and repeated as the
application changes.

It explains the order to do things in and gives two complete configurations. Each setting
is explained in the README's [Configuration](../README.md#configuration) section and in
[`sulayi.example.yaml`](../sulayi.example.yaml).

- [Choose your use case](#choose-your-use-case)
- [Why a configuration finds more](#why-a-configuration-finds-more)
- [Set up the assessment](#set-up-the-assessment)
- [Example: a pre-production assessment](#example-a-pre-production-assessment)
- [Example: a production audit](#example-a-production-audit)
- [Read the result](#read-the-result)
- [Fix, verify and repeat](#fix-verify-and-repeat)
- [What belongs in version control](#what-belongs-in-version-control)

## Choose your use case

| | Quick local assessment | Pre-production assessment | Authorized production audit |
|---|---|---|---|
| **For** | a first look while you develop | deciding what to fix before a release | checking a live application you may test |
| **Target** | your machine | an isolated, production-like environment | the live origin, named exactly |
| **Configuration** | none needed | `sulayi.yaml` | its own file, such as `sulayi.production.yaml` |
| **Accounts and data** | none | dedicated test accounts, synthetic data | dedicated test accounts, and records they already own |
| **Profile** | `standard` (default) | `standard` | `safe` |
| **Changes data** | no, without a configuration | only the records and fixtures you declare | no; signing in is the one exception |

`aggressive` can change or destroy anything the target holds. Use it only on an isolated
environment you can throw away, and **never on production**.

## Why a configuration finds more

Given only a URL, Sulayi is an anonymous visitor. It cannot know which accounts exist, who
owns which record, or which routes are meant to be public. Each thing you declare removes
one of those limits:

| You declare | Sulayi can then |
|---|---|
| Test accounts (`identities`) | compare an anonymous response with a legitimate one, which is what lets a missing-authentication finding be **confirmed** rather than suspected |
| Two accounts and what each owns (`records` or `resources`, with `access.owned`) | test whether one account can reach another's data |
| Roles (`access.roles`) | test whether a lesser role can call administrative reads |
| Routes that need sign-in (`access.protected`, `access.public`) | judge routes no specification describes |
| A specification, source or browser recording | reach operations a crawl would never find |

A configuration widens what can be tested. It does not make the result complete:
[Read the result](#read-the-result) covers what to check before relying on one.

## Set up the assessment

Run every command from the directory that holds `sulayi.yaml`. Relative paths in the file
are resolved from where you run Sulayi, not from where the file is.

### 1. Install and generate the configuration

```bash
go install github.com/jaylordibe/sulayi/cmd/sulayi@latest
sulayi init
```

`init` writes a commented `sulayi.yaml`. When you fill in a section, replace its empty
`[]` or `{}` placeholder. The generated file is shorter than
[`sulayi.example.yaml`](../sulayi.example.yaml): copy `records`, `access.owned`,
`access.roles`, `discovery.browser` and `discovery.surface` from there when you need them.
An unknown or misspelled setting is an error, never ignored.

### 2. Set the target and scope

`target.baseURL` is the origin you are authorized to test, and it is always in scope. Add
to `scope.include` only for another origin you are also authorized to test. Set
`scope.allowPrivateAddresses` to `true` only when the target is on a private network, and
to `false` for a public one: `init` writes `true`, which suits localhost.

### 3. Add dedicated test accounts

Create accounts for the assessment, with the least privilege that still exercises the
application. Two ordinary users let Sulayi test one against the other; add one account per
role you want compared. Give each a `liveness` route, so that an expired session is
noticed instead of read as a refusal. See [Identities](../README.md#identities).

Keep the credentials out of `sulayi.yaml`, in a file git ignores:

```bash
printf '%s\n' '.env.sulayi.local' '.sulayi/' >> .gitignore
touch .env.sulayi.local && chmod 600 .env.sulayi.local
```

```bash
# .env.sulayi.local
ALICE_EMAIL=alice@example.test
ALICE_PASSWORD=change-me
```

Sulayi refuses a credentials file that git tracks, and warns about one that no ignore rule
covers. A variable already set in your shell takes precedence over the file.

### 4. Declare what should be allowed

State the rules your application is meant to enforce: which routes need sign-in, which
records are private to their creator, and which reads belong to a role. Sulayi tests what
you declare and draws no conclusion about a path no rule covers.

### 5. Give it something to test ownership with

- **`records`** (preferred, on an isolated environment): Sulayi creates one record as each
  account, tests it from the others, deletes it and checks that it is gone.
- **`resources`**: a record that already exists. Reads need only its id and owner. A write
  test also needs `mutation`, and `disposable: true` for that exact record.

### 6. Give it the surface

Use what you have; sources combine.

| Source | Setting |
|---|---|
| OpenAPI document | `discovery.openAPIFile` or `discovery.openAPIURL` |
| Laravel or NestJS source | `adapters`, with an adapter built by `make build` in a Sulayi checkout |
| Browser recording | `sulayi attack --har ./app.har` |
| Single-page application | `discovery.browser.enabled: true`, with Chrome or Chromium installed |
| Server-rendered links | the crawler, on by default |

A HAR file holds real cookies and tokens. Sulayi keeps none of them, but the file still
does: do not commit it.

### 7. Choose external engines, if any

Engines are optional, and more of them is not better. Install one because its question
applies to your application and its prerequisites are met:

| You want to know about | Engine | It needs |
|---|---|---|
| vulnerable dependencies, infrastructure as code | Trivy | `engines.sourceRoot` |
| secrets in the checkout and its history | Gitleaks | `engines.sourceRoot` |
| patterns in your own source | opengrep or Semgrep | `engines.sourceRoot` and rules you supply |
| known vulnerabilities and misconfigurations | Nuclei | `standard` |
| what a passive proxy notices | ZAP, passive mode | `standard` |
| server errors on generated input | Schemathesis | `standard` and `discovery.openAPIFile` |

```bash
sulayi engines list
sulayi engines install trivy
```

All of them need Docker or Podman. An installed engine runs whenever the assessment can
use it, so set `enabled: false` for one you do not want in this run. Those that send
requests share up to half of `maxRequests`; raise the budget before relying on them. Their
results are observations that Sulayi has not verified. See
[External engines](engines/README.md).

### 8. Check, then run

```bash
sulayi doctor --env .env.sulayi.local
sulayi attack --env .env.sulayi.local
```

`doctor` shows whether each credential can be found and what is installed. It contacts
nothing, so it cannot tell you that a password is wrong; the run's output does. If it says the
configuration could not be read, `sulayi attack` prints the reason, before sending
anything.

## Example: a pre-production assessment

Use an environment that is **isolated** and **production-like**: the same build,
configuration and access rules as production, with synthetic data and nobody else
depending on it. Differences weaken the conclusion, so record them under `environment`.

This is a complete `sulayi.yaml` for an application with orders, two customers and an
administrator. Replace the paths, fields and names with your own.

```yaml
apiVersion: sulayi/v1

target:
  baseURL: https://staging.example.com
  name: orders

scope:
  allowPrivateAddresses: false       # true if staging is on a private network

assessment:
  profile: standard
  maxRequests: 3000
  requestsPerSecond: 10
  stateChangingOperations: ["GET /logout"]

identities:
  - id: alice
    role: customer
    authentication:
      type: login
      login:
        path: /api/auth/login
        body:
          email: { env: ALICE_EMAIL }
          password: { env: ALICE_PASSWORD }
        session:
          bearer: /accessToken
    liveness: { method: GET, path: /api/users/me }
  - id: bob
    role: customer
    authentication:
      type: login
      login:
        path: /api/auth/login
        body:
          email: { env: BOB_EMAIL }
          password: { env: BOB_PASSWORD }
        session:
          bearer: /accessToken
    liveness: { method: GET, path: /api/users/me }
  - id: admin
    role: admin
    authentication:
      type: login
      login:
        path: /api/auth/login
        body:
          email: { env: ADMIN_EMAIL }
          password: { env: ADMIN_PASSWORD }
        session:
          bearer: /accessToken
    liveness: { method: GET, path: /api/users/me }

access:
  protected: ["/api/**"]
  public: ["/api/health", "/api/auth/**"]
  owned:
    - paths: ["/api/orders/*"]
      reachableBy: [admin]           # administrators may read any order, by design
  roles:
    - paths: ["/api/users"]
      allow: [admin]

records:                             # created, tested across accounts, then deleted
  - type: order
    create:
      path: /api/orders
      body:
        reference: { random: true }
        quantity: { value: 1 }
    id: /id                          # where the response holds the id; /data/id if wrapped
    delete: /api/orders/{id}
    as: [alice, bob]

resources:                           # an existing test order, for the write test
  - id: order-alice
    type: order
    owner: alice
    crossOwnerAccess: denied
    values:
      orderId: "1001"
    nonOwners: [bob]
    disposable: true                 # this exact order may be changed
    mutation:
      values:
        note: "sulayi-marker"

discovery:
  openAPIFile: ./openapi.json

environment:
  name: staging
  differences:
    - "data: synthetic"
```

```bash
sulayi doctor --env .env.sulayi.local
sulayi attack --env .env.sulayi.local
```

Real configurations that run every week against real applications:
[Laravel](../evals/reference/laravel-api-starter.sulayi.yaml),
[Laravel without a specification](../evals/reference/laravel-api-starter.specless.sulayi.yaml)
and [NestJS](../evals/reference/nestjs-api-starter.sulayi.yaml).

## Example: a production audit

Assess an equivalent pre-production environment first, and use production only for what
that environment cannot answer. Before you start:

- **Get written authorization** for the exact origin, the dates and the accounts. Check
  whether your hosting, CDN or API providers have their own testing rules.
- **Tell the people who run it.** Agree on a time window, who is watching, and who can ask
  you to stop. Ctrl-C stops the run and still writes the report.
- **Use dedicated test accounts**, never a customer's or a colleague's, and test only
  records those accounts own.
- **List the reads that are not harmless.** Under `safe`, Sulayi assumes a GET changes
  nothing. Put a GET that does in `stateChangingOperations`, and an expensive one, such as
  an export, in `excludeOperations`.

`safe` does not mean silent. Sulayi signs in as each account, which your application may
record or alert on. It then sends real reads, including harmless test values in query and
path parameters. It creates no records, runs no write tests, and leaves out the SQL and
template injection checks and every engine that sends requests.

Keep this in its own file, `sulayi.production.yaml`, so that a pre-production setting can
never be pointed at production by accident:

```yaml
apiVersion: sulayi/v1

target:
  baseURL: https://app.example.com
  name: orders-production

scope:
  allowPrivateAddresses: false

assessment:
  profile: safe
  maxRequests: 300
  maxDurationMinutes: 30
  requestsPerSecond: 2
  concurrency: 1
  stateChangingOperations: ["GET /logout"]
  excludeOperations: ["GET /api/reports/export"]

identities:
  - id: audit-a
    role: customer
    authentication:
      type: login
      login:
        path: /api/auth/login
        body:
          email: { env: AUDIT_A_EMAIL }
          password: { env: AUDIT_A_PASSWORD }
        session:
          bearer: /accessToken
    liveness: { method: GET, path: /api/users/me }
  - id: audit-b
    role: customer
    authentication:
      type: login
      login:
        path: /api/auth/login
        body:
          email: { env: AUDIT_B_EMAIL }
          password: { env: AUDIT_B_PASSWORD }
        session:
          bearer: /accessToken
    liveness: { method: GET, path: /api/users/me }

access:
  protected: ["/api/**"]
  public: ["/api/health", "/api/auth/**"]

resources:                           # an order audit-a already owns; it is only read
  - id: audit-order
    type: order
    owner: audit-a
    crossOwnerAccess: denied
    values:
      orderId: "1001"

discovery:
  openAPIFile: ./openapi.json
  crawl:
    maxPages: 20

environment:
  name: production
```

```bash
sulayi doctor -c sulayi.production.yaml --env .env.sulayi.production
sulayi attack -c sulayi.production.yaml --env .env.sulayi.production
```

Add `.env.sulayi.production` to `.gitignore` first. Start with a small budget like this
one, look at the effect on the application, and raise it only with the agreement of the
people running it. A run that uses up its budget stops and exits `4`; its ledger lists what
was not reached.

The evidence can contain production data. Redaction reduces that but does not guarantee
it, so store the run directory as you would any other production data, and delete it when
you no longer need it.

## Read the result

Open `report.html` in the run's directory under `.sulayi/runs/`, or run `sulayi report`.

**A run with no findings does not establish that an application is free of
vulnerabilities.** It means the checks that ran, on the operations they reached, found
nothing. Before you rely on it, look at:

1. **Findings.** *Confirmed* was proven; *suspected* was not, and says why. Read the
   evidence behind each, and investigate suspected findings rather than dismissing them.
2. **Accounts.** An account that could not sign in, or lost its session, takes its tests
   with it. **The run can still exit `0`**, so check that every account was usable.
3. **Blocked checks and untested operations.** Each ledger row has a cause. `no_oracle`,
   `missing_identity` and `missing_resource` usually mean there is something more to
   declare in `sulayi.yaml`.
4. **Weakness classes not assessed.** Several are never assessed natively, including
   injection in request bodies. See [Weakness classes](coverage.md) and
   [Status](../README.md#status), and cover those another way, such as code review or
   manual testing.
5. **External observations.** Triage them yourself. They never fail a run.
6. **Cleanup.** `CLEANUP INCOMPLETE` names each record left behind or not restored. Fix
   those by hand. **It does not change the exit code**, so check for it.

## Fix, verify and repeat

```bash
sulayi report                                        # findings, with their refs
sulayi verify <ref> --env .env.sulayi.local          # after the fix is deployed
```

`verify` re-runs that one check and answers *reproduced*, *fixed* or *inconclusive*.
Inconclusive is not fixed. For a production finding, pass the same
`-c sulayi.production.yaml`. When the fixes are in, run the whole assessment again: a fix
can expose something else.

Then make it routine. Run the assessment in CI against an instance the job starts, so that
a change which breaks an access rule fails the build: see [Running in CI](ci.md). Update
`sulayi.yaml` when you add a role, a private record type or a public route.

## What belongs in version control

| Commit | Keep out |
|---|---|
| `sulayi.yaml`: it accepts references to credentials, never the values | `.env.sulayi.local` and every other credentials file |
| the OpenAPI document it refers to | `.sulayi/`: reports, evidence and request logs |
| your own source-analysis rules | HAR recordings |

Reviewing `sulayi.yaml` like code is worth doing: a change to `access` is a change to what
your application is expected to enforce. Look for internal hostnames before you commit it
to a public repository.

A [baseline](ci.md#only-new-findings-fail-the-build) is a report, so it lists weaknesses
you have not fixed. Keep it where only the people who may know about them can read it.
