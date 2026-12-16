# AGENTS.md

Repository truth for every coding agent. Keep it short: only what applies to most changes.
The rules every contributor follows — checks, dependencies, security-sensitive code, style,
commits and releasing — live in [CONTRIBUTING.md](CONTRIBUTING.md) and are not restated
here; read it before changing code.

Engineering methodology (gates, risk tiers, evidence language, review lenses) comes from the
`himoa` plugin and is not restated here. **Where a framework standard conflicts with this
file, this file wins.**

**This file holds rules, not history.** Add a rule only when a change alters something most
changes need. Feature detail belongs in the code, its tests and `docs/`; what changed and
when belongs in the commit history and, at release, in [CHANGELOG.md](CHANGELOG.md).

## Project

Sulayi: a local-first penetration testing CLI for applications you own. Go (version in
`go.mod`), one module, `github.com/jaylordibe/sulayi`; the binary is `cmd/sulayi`, everything
else is under `internal/`. Framework adapters are separate programs in `adapters/`, in their
own languages, speaking the JSON contract in `schemas/`.

It is security software that sends requests to other people's applications. A bug that
widens what it sends, or what it keeps, is worse than a bug that makes it miss something.

## Canonical commands

| Purpose | Command | Notes |
|---|---|---|
| Everything CI runs | `make check` | fmt-check, vet, staticcheck, test, race, govulncheck, tidy-check |
| Tests | `go test ./...` | No network, database, Docker or external engine |
| One test | `go test ./internal/cli/ -run TestName -count=1` | The cadence during implementation |
| Vet | `go vet ./...` | |
| Build | `make build` | Binary and reference adapters into `./dist` |
| Run locally | `go run ./cmd/sulayi attack <target>` | Against an app you own; `--profile safe` changes nothing |

Every change: `go vet ./...` and `go test ./...`. A defect fix has a test that fails without
the fix.

## Non-obvious invariants

- **Every request Sulayi sends goes through `internal/httpx.Client`**
  ([ADR-0019](docs/adr/0019-safety-enforced-at-the-http-client.md)): scope, the safety
  guard, the request budget, pacing and the request log are enforced there and nowhere else.
  Never open a connection, or start a program that opens one, outside it.
- **`Client.Do` returns evidence:** redacted, and cut at `DefaultMaxBodyBytes` (1 MiB).
  **`Client.Relay` reads a response whole**, up to `MaxRelayBodyBytes` (16 MiB, equal to
  `openapi.MaxDocumentBytes`), read-only in every profile and never evidence. The browser and
  a specification fetched by URL use `Relay`; anything that must parse a whole document
  does too.
- **An external engine runs only as a digest-pinned container with no network**
  ([ADR-0030](docs/adr/0030-engines-in-containers-behind-sulayis-client.md)), started through
  `internal/container`; one that tests a running application reaches it only through the
  gateway (`internal/gateway`), whose requests go through `Client.Do` like any other. Its
  results are `observed` with severity `unassessed`, never promoted.
- **A state-changing request is never sent by discovery**, in any profile: the browser
  records it as an operation and sends nothing
  ([ADR-0026](docs/adr/0026-headless-browser-with-no-network-of-its-own.md)).
- **Every output and contract is versioned.** A change to its shape changes its version
  string: the report (`internal/report/json.go`), the run and its evidence
  (`internal/store/store.go`), the configuration and the adapter contract (`schemas/`), and
  the engine registry (`internal/engines/registry.json`).

## Deep references

| Task | Where |
|---|---|
| Contributor rules, adding a check, releasing | [CONTRIBUTING.md](CONTRIBUTING.md) |
| How the system fits together | [docs/architecture.md](docs/architecture.md) |
| Why it is built this way | [docs/adr/](docs/adr/) |
| Threats it defends against | [docs/security/threat-model.md](docs/security/threat-model.md) |
| What is planned and its status | [docs/roadmap.md](docs/roadmap.md) |
| Measurement on real applications | [docs/evaluation/](docs/evaluation/) |
| Dependencies and why others were rejected | [docs/dependencies.md](docs/dependencies.md) |
| External engines | [docs/engines/README.md](docs/engines/README.md) |
| Framework adapters | [docs/adapters/](docs/adapters/) |
| Reporting a vulnerability in Sulayi | [SECURITY.md](SECURITY.md) |
