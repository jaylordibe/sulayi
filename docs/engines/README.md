# External engines

Sulayi runs established scanners where they are stronger than anything it would write
itself: Nuclei's templates, ZAP's passive and active rules, Schemathesis's generated
requests, Trivy's vulnerability database, Gitleaks's secret rules, and a source analyser
(opengrep or Semgrep). It does not reimplement what they do, and it does not believe what
they say.

Why they run the way they do is [ADR-0030](../adr/0030-engines-in-containers-behind-sulayis-client.md);
the threats it answers are T-29 in the [threat model](../security/threat-model.md).

## How an engine runs

- **Only as a container pinned by digest**, on Docker or Podman. There is no setting for
  a binary on your machine. The image and the artefacts an engine needs (Nuclei's
  template corpus, opengrep's binary) come from Sulayi's built-in registry,
  `internal/engines/registry.json`, and are verified against the checksum or signature
  recorded there. Trivy's database, which changes daily, is the one exception: see
  [Trivy and Gitleaks](#trivy-and-gitleaks).
- **With no network of its own** (`--network none`), a read-only root filesystem, a
  non-root user, and memory, CPU, process and time limits. It never receives your
  credentials, your environment or a registry login.
- **Engines that read local files** (Trivy, Gitleaks, the source analyser) see only the
  checkout in `engines.sourceRoot`, mounted read-only.
- **Engines that send requests** (Nuclei, ZAP, Schemathesis) share the network namespace
  of Sulayi's gateway, a container with no network either. The gateway carries bytes
  over its standard input and output to the Sulayi process, which sends each request
  through the same client as every native check: scope, the profile's safety guard,
  pacing, the request budget and the request log apply, and the log names the engine
  that sent each request. HTTPS is terminated with a certificate authority made for the
  run, whose key never leaves Sulayi's memory. Before any engine joins it, a probe in the
  gateway's namespace must show that it has no interface but loopback, reaches no host
  address and resolves no name; otherwise the gateway is stopped and the engines do not
  run.
- **Engines may use at most half of `maxRequests`**, so the native checks that run after
  them keep the rest. Each target-facing engine is allotted an equal part of what is left
  of that half, among itself and those that may still run after it, so the first cannot
  spend what the others are owed; what one leaves goes to the next. An engine whose
  requests stopped being sent is reported as partial and claims no weakness class. One
  that streams its results (Nuclei) is stopped 15 seconds after its part is spent, since
  nothing more it asks for is sent, and what it reported until then is kept. ZAP and
  Schemathesis, which write their reports at the end, are left to finish. Under the default
  budget of 1,000 that is a few hundred requests for Nuclei, against more than 12,000 HTTP
  templates: raise `maxRequests`, or narrow the templates, for a scan that means something.
- **A failure is diagnosed from its end.** An engine's diagnostics keep the last 4 KiB it
  wrote, where it says why it stopped, not its start-up output.
- **Engines send as an anonymous visitor.** No identity's credential reaches an engine
  or the gateway; anything reachable only when signed in is not scanned by them, and
  every run says so.

## What their results mean

**Every engine result is `observed`.** Sulayi's severity for it is `unassessed`, which has
no rank and cannot satisfy a policy threshold. An engine saying `critical` is that
engine's opinion of its own rule. Two engines agreeing is not verification: a finding
another engine reported at the same place for the same weakness is listed under
`related`, and nothing else about either changes.

A weakness class counts as assessed by an engine only when the engine completed and its
integration claims the class; the report's `classes` matrix says, for each class, which
native checks and which registered engines can assess it, and what did in this run.

## Installing

Nothing is installed during an assessment, and nothing is installed unless you ask.

```sh
sulayi engines list              # what exists, approved versions, what each adds
sulayi engines install trivy     # pull by digest, download and verify its artefacts
sulayi engines status            # what is installed and verified here
sulayi engines update            # move to the registry's newest approved version
sulayi engines use trivy@0.77.0  # select another installed, approved version
sulayi doctor                    # runtime, gateway and engines, changing nothing
```

Installed engines live in `sulayi/engines` under your user cache directory (or `SULAYI_ENGINES_DIR`). Images are
pulled with an empty registry configuration, so a login stored for Docker or Podman is
never read.

## Which engines run

An installed engine runs when the assessment can use it and the profile allows it.
`enabled: false` keeps one off; `enabled: true` requires it, so its absence is reported
as blocked rather than unavailable.

| Engine | Registry version | Needs | Profile | Assesses |
|---|---|---|---|---|
| Trivy | 0.77.0 | `sourceRoot` | `safe` | vulnerable dependencies, infrastructure as code |
| Gitleaks | 8.30.1 | `sourceRoot` | `safe` | secrets in the checkout and its git history |
| opengrep / Semgrep | 2.1.0 / 1.189.0 | `sourceRoot`, `sast.rules` | `safe` | your own source rules |
| Nuclei | 3.11.1 | the gateway | `standard` | known vulnerabilities and misconfigurations (templates) |
| ZAP passive | 2.17.1 | the gateway | `standard` | what passive rules see while spidering |
| ZAP active | 2.17.1 | the gateway | `aggressive` | ZAP's active scanner, which sends attack payloads |
| Schemathesis | 4.36.1 | the gateway, `discovery.openAPIFile` | `standard` | server errors and accepted invalid input, per documented operation |

Sulayi carries the gateway's image pinned by digest, the one its release published;
installing or updating Nuclei, ZAP or Schemathesis pulls it, and `sulayi doctor` shows it. `make gateway-image build` replaces it with a gateway built from your
checkout, for development.

## Nuclei

```yaml
engines:
  nuclei:
    templates: ./nuclei-templates   # optional; default: the registry's pinned corpus
    severity: [high, critical]
    rateLimit: 50
```

Passed on every run: `-proxy` to the gateway and `-proxy-internal`, `-no-interactsh`
(out-of-band callbacks would go to a third-party service), `-disable-update-check`, and
`-disable-unsigned-templates` unless you set `allowUnsignedTemplates: true` for a corpus
of your own. A directory of only unsigned templates is refused before the run, because
Nuclei would exclude every one and report a clean scan having run nothing. Whether
Nuclei's `dns`, `network` and `ssl` templates honour the proxy is not documented; in the
gateway they reach nothing, and their classes stay unassessed.

## ZAP

```yaml
engines:
  zap:
    mode: passive   # or active, which needs profile: aggressive
```

ZAP runs one automation plan: its spider with form submission and posting off, its
passive rules, then (active mode only) its active scanner, against the target alone.
Passive mode is gated at `standard`, not `safe`, because a spider follows every link and
a link can change state with a GET nobody listed. A passive run does not assess injection
or cross-site scripting and does not claim to.

## Schemathesis

```yaml
discovery:
  openAPIFile: ./openapi.yaml
engines:
  schemathesis: {}
```

Schemathesis generates requests for every operation the document declares, with a fixed
seed so two runs generate the same requests, and reports server errors and invalid input
the operation accepted. Under `standard` it generates reads only; under `aggressive`,
every method and its stateful phase. Each phase runs once, bounded by its example count,
with one worker; no time budget is passed, because with one Schemathesis fuzzes until the
time is spent and its memory grows until the container is killed. An observation is one
Schemathesis failure code on one operation (`ST101` server error, `ST102` and `ST121`
server errors on content negotiation, `ST201` invalid input accepted), read from the codes
its JUnit report lists, never from the failure text. Its results claim no weakness class.

## Trivy and Gitleaks

Both read `engines.sourceRoot` with no network. Trivy's vulnerability database changes
daily, so the registry pins where it comes from (`ghcr.io/aquasecurity/trivy-db:2`) and its
format, not its content: `sulayi engines install` fetches the current one over TLS, checks
it against the manifest fetched in the same session, and records that manifest's digest; a
run uses the recorded database and never updates it; it does not
assess Java archives without a Java database. Gitleaks is asked to redact, and the
matched text is never read: an observation names the rule, file, line and commit.

## Source analysis

```yaml
engines:
  sourceRoot: ../my-application
  sast:
    engine: opengrep   # or semgrep
    rules: ./sast-rules
```

`rules` is required and must be a local path: a registry identifier such as `p/default`
fetches over the network and, for Semgrep, enables telemetry. opengrep and Semgrep do
not share a command line, and Sulayi builds each one's own. Matched source lines are not
imported, because secrets live in source. A source observation is not runtime proof.

## Platforms

Every engine, the target-facing ones through the gateway, has been run live on Docker
Desktop for macOS (arm64) against its pinned image. The isolation test
(`gateway.TestLiveIsolation`) has passed there and can be run on Linux Docker by the manual
`live container isolation` job in CI. Podman is supported through the same CLI flags but has
not been run live. Whatever the runtime, a run checks before any engine joins the gateway
that a container in the gateway's namespace can reach nothing but Sulayi, and stops the
engines that need it if that does not hold.

## When something goes wrong

| | |
|---|---|
| Not installed, or no container runtime | `unavailable`, naming what that leaves unassessed |
| Required (`enabled: true`) but cannot run | `blocked`, with the reason |
| Profile does not permit it | `blocked{safety_policy}` |
| Crash, timeout, output flood or malformed output | `blocked`; output is refused, never truncated into a result |
| Ran out of its share of requests, or incomplete results | partial: results kept, **no class claimed** |
| Gateway isolation not shown | the gateway is stopped and the engines that need it do not run |

None of these is ever an empty result. An engine that did not run assessed nothing, and
the report says which classes that leaves unassessed.
