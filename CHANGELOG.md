# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[semantic versioning](https://semver.org/). Before 1.0, output schemas changed between minor
versions; from 1.0 they are stable `v1` contracts. Each carries its own version string so a
consumer can detect a change rather than misparse.

A version's section is written when that version is released; see
[Releasing](CONTRIBUTING.md#releasing).

## [1.0.0] - 2026-12-18

The stable release: the contracts are `v1`, and two safety defects are fixed. Release notes
written for users are in [docs/releases/v1.0.0.md](docs/releases/v1.0.0.md).

### Changed

- **Every contract is a stable `v1`:** configuration `sulayi/v1`, report `sulayi.report/v1`,
  run directory `sulayi.run/v1`, evidence `sulayi.evidence/v1`, adapter contract
  `sulayi.adapter/v1`. Their shape and meaning are those of v0.4.0. Within a major version
  fields are added, never removed or repurposed.
- **The v0.4.0 versions are still read:** a `sulayi/v1alpha2` configuration, a
  `sulayi.report/v1alpha5` baseline and a `sulayi.adapter/v1alpha1` adapter document work
  unchanged.

### Fixed

- **An expired session no longer reads as a role boundary that held.** When a test
  account's credential turned out to have expired mid-run, the cross-role rows that relied on
  it stayed `executed`, so a refusal caused by the expired session counted as an enforced
  boundary and could make `sulayi verify` report a cross-role finding as fixed. Those rows
  are now withdrawn as `blocked` (`authentication_failed`), like cross-owner rows already were,
  and a cross-role finding on a route addressed through a fixture is demoted to suspected.
- **The README's command, flag and status tables** list `sulayi engines` and `--baseline`,
  say that a policy failure outranks a stopped run in the exit code, and state the browser's
  Juice Shop measurement.

### Security

- **Another spelling of an operation listed in `stateChangingOperations` is refused like
  the operation itself.** A listed `GET` also covers its `HEAD`; the path is compared decoded
  and case-insensitively; a parameter may fill part of a segment (`/export/{id}.csv`, which
  matched nothing before); and once any operation is listed, a path with a dot segment, an
  encoded character that survives decoding, or a `;` parameter is treated as state-changing.
  Before, a
  page in the browser or an engine through the gateway could send `HEAD /logout`,
  `GET /Logout` or `GET /x/../logout` under `safe` against a listed `GET /logout`.
- **A rules or template checkout's `.git/HEAD` is read only inside its `.git` directory**,
  regular files only, so a third-party checkout cannot put another file's first bytes into a
  report's provenance.

### Added

- [docs/maintenance.md](docs/maintenance.md): how engine versions, databases and
  dependencies are kept current after 1.0, and how an engine is added. Dependabot keeps Go
  modules and the SHA-pinned Actions current.

## [0.4.0] - 2026-12-16

Established security engines, run inside Sulayi's boundary. Release notes written for users
are in [docs/releases/v0.4.0.md](docs/releases/v0.4.0.md).

### Added

- **External engines as digest-pinned containers** ([ADR-0030](docs/adr/0030-engines-in-containers-behind-sulayis-client.md)).
  Trivy, Gitleaks and opengrep or Semgrep CE read `engines.sourceRoot` with no network.
  Nuclei, ZAP (passive, or active under `aggressive`) and Schemathesis reach the target only
  through Sulayi's gateway, a container with no network whose every request goes through
  Sulayi's client, after a per-run isolation check. Results are imported as `observed` with
  severity `unassessed` and never promoted. Docker or Podman is required for engines; nothing
  else needs it.
- **`sulayi engines`** lists, installs, verifies, updates and rolls back the approved engine
  versions, which ship inside Sulayi. Nothing is
  installed implicitly. An installed engine that applies runs; `enabled: false` keeps it off,
  `enabled: true` makes its absence a blocked ledger row.
- **A class matrix in the report:** for each weakness class, what assessed it natively and
  which engines could have. Engine results that point at a native finding are related to it.
- **Markdown and self-contained HTML reports** (`report.md`, `report.html`) beside
  `report.json` and SARIF. The HTML runs no script and loads nothing.
- **Baselines** (`policy.baseline`, `--baseline`): a finding an earlier run against the same
  origin accepted, at the same or a higher state and severity, does not fail the policy.
- **A native TLS check:** no modern protocol version, deprecated versions, and certificates
  that do not verify or are about to expire.
- **Request shapes in the surface model** ([ADR-0027](docs/adr/0027-request-shapes-in-the-surface-model.md)):
  operations carry their request body and parameter schemas and security schemes, through one
  `$ref` resolver with a work budget. Swagger 2.0 documents are read.
- **Record creation bodies synthesized from the request schema** ([ADR-0029](docs/adr/0029-request-synthesis-and-observed-path-templates.md)):
  a recipe names only what the schema cannot know. Owner, user, tenant and role fields are
  always the operator's.
- **Observed ids become path parameters**, so a crawled or recorded surface can be addressed by
  fixtures and access rules.
- **A CI example** in [docs/ci.md](docs/ci.md).

### Changed

- **Configuration is `sulayi/v1alpha2`.** A `sulayi/v1alpha1` file is refused with what to
  change: an engine whose `enabled` is left out now runs when installed and applicable, and
  `executable` and `passEnv` are gone.
- **Report `sulayi.report/v1alpha5`, run `sulayi.run/v1alpha2`.** A finding's id includes the
  identity and the input it is about, so two findings on one operation stay two
  ([ADR-0028](docs/adr/0028-finding-identity-and-the-weakness-catalogue.md)); the SARIF fingerprint follows, and a suspected
  result is SARIF level `none`.
- **Engines share the request budget.** Together they may use at most half of `maxRequests`,
  each an equal part of what is left; every engine request is in `requests.jsonl` with
  `source: engine:<id>`.
- **One route answering bad input with a 500 no longer stops a run.** A route's first server
  error counts toward the failing-target guard and its repeats do not; connection failures and
  gateway errors count every time.
- **`classesNotAssessed` and `docs/coverage.md` come from one weakness-class catalogue.**

### Removed

- **Engines as host executables:** `engines.<id>.executable` and `passEnv`.

### Fixed

- A crawled or browsed path is no longer also listed as undocumented.
- A malformed document at a guessed path no longer aborts a run that has another source.
- A login identity takes in cookies its origin rotates.
- A cross-owner `PUT` is restored from the owner's full prior representation, and not sent
  when that cannot be done.
- A malformed security declaration is treated as unstated, never as public.

### Security

- **Go 1.27.5 and `golang.org/x/net` v0.64.0**, for four reachable standard-library
  vulnerabilities.
- **Private addressing covers only the target and exactly listed hosts**, never a
  wildcard-matched one.
- **Evidence values under secret-named JSON keys, and card numbers, are redacted**, including in
  a body cut at the evidence limit.
- **What the gateway does not send is answered 403 or 429, never a 5xx**, so an engine cannot
  report Sulayi's own refusal as the target failing.

## [0.3.0] - 2026-12-11

Release notes written for users are in [docs/releases/v0.3.0.md](docs/releases/v0.3.0.md).

### Changed

- **`target.disposable` covers only the configured target.** It declares the
  `target.baseURL` written in the same `sulayi.yaml` disposable; a different URL given on the
  command line is not covered, so `aggressive` is refused for it, with `--yes` or without.
- **A target answering 429 or 503 is paused for, and a failing target is left alone.** Every
  request to that origin waits for its `Retry-After` (at most 60 seconds) or a doubling
  backoff; when half of its last responses (at least 20, window 50) are server errors or
  connection failures, nothing but fixture restoration is sent to it and the run stops as
  aborted.

### Fixed

- **The missing-authentication check never repeats a state-changing request as a legitimate
  user** to confirm a finding under `aggressive`; such a finding stays suspected.
- **OpenAPI parameters declared on a path item apply to its operations**; they were dropped.

## [0.2.1] - 2026-12-11

Release notes written for users are in [docs/releases/v0.2.1.md](docs/releases/v0.2.1.md).

### Fixed

- **A specification larger than 1 MiB fetched by URL is read whole.** It was cut at the
  evidence limit and reported as malformed. A specification found at a well-known path or
  named by `discovery.openapiURL` now has the same 16 MiB limit as one read from a file, and
  one past it is refused for its size.

## [0.2.0] - 2026-12-10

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

## [0.1.0] - 2026-11-27

### Added

- First public release. What it tests, how it keeps an assessment safe, how it was measured
  and what it does not test are in the
  [release notes](docs/releases/v0.1.0.md). The development history that led to it is in
  [docs/history.md](docs/history.md).

[1.0.0]: https://github.com/jaylordibe/sulayi/compare/v0.4.0...v1.0.0
[0.4.0]: https://github.com/jaylordibe/sulayi/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jaylordibe/sulayi/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/jaylordibe/sulayi/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/jaylordibe/sulayi/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jaylordibe/sulayi/releases/tag/v0.1.0
