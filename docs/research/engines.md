# Engine selection

Conducted 2026-12-16 against primary sources: each project's LICENSE file and release page
through the public GitHub API, and its official documentation. It updates
[ecosystem.md](ecosystem.md) (2026-09-05), which stays as the record of that date. Anything not
confirmed from a primary source is marked UNKNOWN. The decision it informs is
[ADR-0030](../adr/0030-engines-in-containers-behind-sulayis-client.md).

The criterion is the smallest set of engines that adds coverage Sulayi's native checks do not
have, that can run inside the boundary ADR-0030 sets, and that Sulayi can pin and verify. The
number of engines is not a goal.

## Selected

| Engine | Adds | Licence | Stable release checked | Integrity upstream publishes | Runs as |
|---|---|---|---|---|---|
| ZAP | Passive response analysis (headers, cookies, disclosure); active scanning | Apache-2.0 | 2.17.1 (2026-11-29) | No checksums on the release; images on `ghcr.io/zaproxy/zaproxy` | Passive: offline over Sulayi's own traffic. Active: through the gateway, `aggressive` only |
| Nuclei + nuclei-templates | Known CVEs and technology misconfigurations | MIT; templates MIT | v3.11.1 (2026-08-08); templates v10.5.4 (2026-12-04) | `*_checksums.txt` | Through the gateway |
| opengrep | Static analysis with cross-function taint | LGPL-2.1 (invoked, not linked) | v2.1.0 (2026-11-25) | Keyless cosign signature per binary | Offline, source mounted read-only |
| Trivy | Vulnerable dependencies, container images, infrastructure as code | Apache-2.0 | v0.77.0 (2026-12-01) | Sigstore bundle per artefact | Offline with a pinned database |
| Gitleaks | Secrets, including git history | MIT | v8.30.1 (2026-03-21) | `*_checksums.txt` | Offline, source mounted read-only |
| Schemathesis | Specification-driven robustness testing (server errors, schema violations) | MIT | v4.36.1 (2026-12-14) | None on GitHub; image on Docker Hub | Through the gateway; reads only under `standard`, every method under `aggressive` ; run live against crAPI through the gateway, its arguments checked against the pinned image's `run --help` |

Notes that shaped the integrations:

- **ZAP** `-silent` stops unsolicited requests including update checks. Its automation
  framework's `import` job accepts HAR with `sendRequests` defaulting to false; that route was
  dropped for a spider through the gateway (ADR-0030), because the HAR Sulayi could export holds
  little. The plan's spider has `processForm` and `postForm` off and no `activeScan` job runs in
  passive mode. The plan runs against the pinned image, passive and active, live through the gateway
  ([measurement entry 4](../evaluation/mvp-measurement.md)). Whether ZAP's upstream HTTP proxy
  covers every connection is not documented (UNKNOWN); under ADR-0030 a connection that bypasses
  it fails rather than leaks.
- **Nuclei** sends to its first answering `-proxy`; `-proxy-internal` extends that to its own
  internal requests. Whether `dns`, `network` and `ssl` templates honour the proxy is UNKNOWN;
  in the gateway they cannot reach anything, and their classes stay unassessed.
  `-no-interactsh`, `-disable-update-check` and `-disable-unsigned-templates` remain mandatory.
- **Trivy** sends update checks and anonymous telemetry by default; `--skip-version-check
  --disable-telemetry` stop both, and `--skip-db-update --skip-java-db-update --offline-scan`
  run it from a pinned database. The database's own data licensing (NVD, distribution feeds) is
  UNKNOWN; Sulayi does not redistribute it, the runtime pulls it from upstream.
- **Gitleaks** is the weakest choice on maintenance: no release in nine months, two commits
  between September and October 2026. It stays only if the benchmark shows secret detection
  Trivy does not have (history scanning); otherwise it is removed.

## Rejected or deferred

| Candidate | Decision | Reason |
|---|---|---|
| Katana | Rejected | Duplicates the native crawler and the headless browser (ADR-0021, ADR-0026), which already relay through Sulayi's client |
| ProjectDiscovery httpx | Rejected | Duplicates `httpx.Client` probing |
| Playwright | Rejected | The CDP browser (ADR-0026) covers discovery without Node or a browser download |
| RESTler | Rejected | No GitHub releases, no commit since 2026-02-13, telemetry to Microsoft on by default, .NET and Python runtime |
| OSV-Scanner | Deferred | Apache-2.0, SLSA3 provenance, a true offline mode — but it overlaps Trivy's dependency scanning. Not integrated: a comparison of the two on the same lockfiles decides whether it replaces Trivy for dependencies, and has not been run |
| OWASP Dependency-Check | Rejected | JVM, network data feeds by default, overlaps Trivy. Canonical repository moved to `dependency-check/DependencyCheck` |
| Checkov | Rejected | Overlaps Trivy's infrastructure scanning; fetches platform policy metadata by default |
| SSLyze | Rejected | AGPL-3.0; Python |
| testssl.sh | Deferred | GPL-2.0, invoked only, acceptable — but a TLS scanner needs a raw TCP path out of the sandbox, not an HTTP proxy. A native TLS observation (protocol versions, certificate, HSTS) covers local and staging targets; legacy cipher suites are documented as not assessed |
| Semgrep CE | Kept as an alternative | The existing integration stays; it runs against its pinned image, with telemetry and the version check off |

## Rule corpora

Sulayi ships none. nuclei-templates (MIT) is pinned in the registry like an engine. The
Semgrep rules licence forbids redistribution and service use. `opengrep-rules` carries
LGPL-2.1 with the Commons Clause and was archived on 2025-11-28. Operators point opengrep at
their own rules or a redistributable set such as GitLab's `sast-rules` (MIT).
