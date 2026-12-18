# Maintenance

How Sulayi is kept current after 1.0. It uses the repository's existing tooling — Dependabot,
CI, `govulncheck` and the engine registry — and nothing built for the purpose.

## What is pinned, and where

| What | Pinned in | Updated by |
|---|---|---|
| Go toolchain and modules | `go.mod`, `go.sum` | Dependabot (weekly), `govulncheck` in CI (every push and weekly) |
| GitHub Actions | workflow files, by commit SHA | Dependabot (weekly) |
| Engine images, opengrep binary, Nuclei templates | `internal/engines/registry.json`, by digest or checksum | a maintainer, below |
| Trivy's vulnerability database | the source tag and format in the registry; the content is recorded per install | the user: `sulayi engines install trivy` again |
| The gateway image | `internal/gateway/image.go`, by digest | the `gateway image` workflow, at every release |

## Upstream engine releases and advisories

Watch each engine's upstream repository (`upstream` in the registry) for releases and
security advisories. Move an engine only for a reason: a security fix in it, a defect that
affects Sulayi's results, or an incompatibility. A newer version is not a reason by itself.

A security advisory in an engine is assessed against how Sulayi runs it: no network of its
own, read-only root filesystem and mounts, no capabilities, resource limits, and — for
target-facing engines — every request through Sulayi's client. An advisory those controls
do not contain is a reason for a patch release.

## Approving a new engine version

1. Add the version to the engine's `versions` in `internal/engines/registry.json`, newest
   last, with its digest (`docker buildx imagetools inspect <image>:<tag>` gives the index
   digest), upstream release date, today's date as `approved`, and an `integrity` line that
   says exactly what was checked (signature, published checksum, or digest as served).
   Keep the previous version: `sulayi engines use` rolls back to it.
2. `go test ./internal/engines/` checks the registry is well formed and verifiable.
3. Install and run it locally against a pinned target from `evals/mvp` (Docker or Podman):
   `sulayi engines install <id>`, then a run with that engine on. Its results must still
   parse (each engine's package tests its parser on sample output; add a sample if the output changed), its
   observations stay `observed`, and for a target-facing engine `requests.jsonl` shows
   every request it sent with `source: engine:<id>` and nothing outside scope.
4. For a target-facing engine, run the manual CI job `live container isolation`.
5. Ship it in the next patch release. Users get it with `sulayi engines update`.

Template corpora and rule sets are versioned the same way: the Nuclei template corpus is a
registry entry of its own; Semgrep and opengrep rules are the user's (`engines.sast.rules`),
and their commit is recorded in the report.

## Adding an engine

An engine is a code change with tests, never configuration. Add one only when it assesses
something no native check and no existing engine does, and it can run inside the boundary
in [ADR-0030](adr/0030-engines-in-containers-behind-sulayis-client.md) without exceptions.

1. A registry entry as above, with its license (it must be compatible with Apache-2.0 when
   run as a separate program) and its resource limits.
2. A package under `internal/scanner/<id>/` implementing `scanner.Engine`, following
   `internal/scanner/gitleaks` (source) or `internal/scanner/nuclei` (target-facing): a
   fixed argument vector, output read through `scanner.ReadOutput`, and results
   normalized, with tests on sample output, including malformed and truncated output.
3. Register it in `internal/cli/engines.go`, add its configuration under `engines` in
   `internal/config` and the schema, and declare the weakness classes it can observe.
4. A record in [docs/research/engines.md](research/engines.md) of why it was chosen, and a
   section in [docs/engines/README.md](engines/README.md).

## Defects and releases

A defect fix carries a test that fails without it. Releases follow
[CONTRIBUTING.md § Releasing](../CONTRIBUTING.md#releasing): a fix-only release is a patch,
a release that adds a feature is a minor version, and a change that breaks a `v1` contract
needs a new major version of that contract — which is avoided.

Before a release, `make check` and CI pass on the exact commit, and a release that changes
detection, the HTTP client, the gateway or an engine carries a new measurement entry in
[docs/evaluation/mvp-measurement.md](evaluation/mvp-measurement.md) (the `MVP measurement`
workflow).
