# ADR-0030: External engines run in pinned containers with no network of their own

- **Status:** Accepted
- **Date:** 2026-12-16
- **Supersedes in part:** [ADR-0015](0015-external-engine-boundary.md) (operator-installed
  host binaries, and "no engine is ever installed"), [ADR-0019](0019-safety-enforced-at-the-http-client.md)
  (Nuclei and ZAP blocked in every profile)
- **Relates to:** [ADR-0026](0026-headless-browser-with-no-network-of-its-own.md), whose
  principle this extends from the browser to every engine

## Context

Sulayi's native checks verify what generic scanners cannot: authentication requirements,
ownership and roles declared by the operator, records it creates and removes. Generic coverage —
known CVEs and technology misconfigurations, passive response analysis, dependency, secret,
container and infrastructure-as-code scanning — is better delegated to engines maintained by
people who do nothing else. The engine selection and its evidence are in
[docs/research/engines.md](../research/engines.md).

Three things stopped that delegation:

1. **Engines open their own connections.** Scope, the safety guard, the request budget, pacing,
   redirect policy and the request log live in `httpx.Client` (ADR-0019). Nuclei and ZAP bypass
   all of it, so they have been blocked in every profile since S0.
2. **Engines are whatever the operator installed.** ADR-0015 recorded the resolved path and the
   tool's own claim about its version, with `Verified: false`. Two runs a week apart were not
   comparable, and a binary named `nuclei` could be anything.
3. **Engines needed credentials to reach signed-in surface,** and handing a bearer token to a
   third-party process pointed at an untrusted target was refused, so ZAP scanned anonymously.

## Decision

**Every external engine runs in an OCI container from an image pinned by digest, started with
`--network none`.** Docker and Podman are supported through their CLIs, supervised by
`internal/proc` like any other child process. Native checks need neither; an assessment without
a container runtime runs every native check and reports each engine as unavailable.

**An engine that needs the target reaches it only through Sulayi's client.** It shares the
loopback-only network namespace of a Sulayi gateway container (`--network container:<gateway>`).
The gateway listens on `127.0.0.1` inside that namespace as an HTTP proxy, and its only channel
out is its standard input and output, which the Sulayi process on the host reads. Sulayi parses
each proxied request and sends it with `httpx.Client.Do`, so every engine request is in scope,
guarded by the profile, counted against the budget, paced, logged in `requests.jsonl` and never
follows a redirect off the authorized origin. HTTPS is intercepted with a certificate authority
generated for the run, held in memory, trusted only by that engine's container and discarded
when the run ends; the real TLS connection to the target is made by `httpx.Client` under its
normal verification.

**The gateway attaches credentials; the engine never holds them.** A gateway is bound to one
identity. Requests it relays carry exactly that identity's origin-bound credential, added by
Sulayi; whatever credential an engine sends is stripped. Engines therefore scan signed-in
surface without receiving a token.

**Isolation is a tested property, not a configuration.** On every supported platform a test
starts an engine container and a canary listener, and requires that a direct connection to the
host, to the container network's gateway, to a public address, and a DNS lookup all fail, while
a control container with networking reaches the canary. An engine whose isolation is not
demonstrated on the platform in use is unavailable, and the report says why: before an engine
joins a gateway, a probe in the gateway's namespace must find no interface but loopback, reach no
address on the machine and resolve no name, or the gateway is stopped. Feasibility was
established on Docker Desktop for macOS before this decision: every direct route failed with
"network is unreachable" and the canary received nothing, while the control connected.

**Engines that read local input need no gateway.** Source, dependency, secret and
infrastructure scanners run with `--network none` and the source root mounted read-only.

**ZAP's passive mode spiders through the gateway rather than reading a HAR.** This decision was
first to run ZAP's passive rules offline over a HAR of the traffic Sulayi already sent. That HAR
would hold little: engines run before the native checks, and Sulayi keeps evidence only for
findings, so the export would be the discovery requests and nothing an application's pages link
to. Instead the passive plan runs ZAP's spider, with form submission and posting off, then its
passive rules, and no active-scan job; every request goes through Sulayi's client, where the
guard refuses a state-changing one. Because a spider follows every link, including a GET that
changes state, passive mode is gated at `standard`, not `safe`. Active mode adds the active
scanner and is gated at `aggressive`.

**Engines share the run's budget, and never all of it.** External engines together may send at
most half of `maxRequests`, so the native checks that run after them keep the rest; an engine
whose requests stopped being sent is partial and claims no class. Every request an engine sends
is logged in `requests.jsonl` with `source: engine:<id>`, which is why the run format is
`sulayi.run/v1alpha2`. The state-changing operations an operator lists are registered with the
guard before any engine runs.

**The registry is embedded, versioned and authoritative.** `internal/engines/registry.json` is
compiled into the binary. Each entry names the upstream source, licence, approved versions
with image digests, rule-corpus or database versions, capabilities, required inputs, permitted
profiles, resource limits and output format. It is never fetched. It names no command an operator
can change: arguments are built by each engine's adapter in Go. A version is approved only by a
change to this file that passes the engine's compatibility tests.

**Sulayi installs engines, explicitly.** `sulayi engines install` pulls only approved digests,
and pulls by digest, so the runtime verifies content addressing; upstream signatures are
checked at approval time and recorded in the registry. Nothing is pulled, updated or replaced
during an assessment. `sulayi engines use <id>@<version>` selects another approved version,
which is also the rollback. Registry credentials stored for the container runtime are not used:
Sulayi runs the runtime with an empty client configuration directory.

**The gateway image is Sulayi's own release artefact.** It is built from `cmd/sulayi-gateway` by
the release workflow, published as `ghcr.io/jaylordibe/sulayi-gateway` and pinned by digest in the
registry like any engine. A development build may build it locally from the same source
(`make gateway-image`) and runs it by its image id, which pins its content as a digest does; the
image reference is fixed when the binary is built, and a binary built without one has no gateway.
The gateway carries bytes and nothing else: HTTP parsing, TLS termination and every decision are
made in the Sulayi process, so the image holds no policy, key or credential.

**Engines are selected by the assessment plan, not by hand.** An installed engine is used when
the plan finds it applicable to the inputs (a target, a specification, a source root), the
profile, and the runtime's isolation; an operator may disable any engine. Every engine appears in
the plan as selected, skipped, blocked or unavailable with its reason.

What does not change from ADR-0015: an engine result is `observed`, its severity `unassessed`,
its own severity and confidence preserved verbatim; agreement between engines is not
verification; coverage is earned by what completed; corpora are pinned and recorded; engines run
one at a time.

## Alternatives considered

**An egress proxy on the host with engines as host processes.** A process told to use a proxy
can ignore it, and a template can address a host of its own choosing. A proxy is enforcement only
when the process has no other route, and only a network namespace gives that portably.

**Host binaries with platform sandboxes** (`unshare` on Linux, `sandbox-exec` on macOS). Two
mechanisms to build and test, one of them deprecated, and neither available on Windows. Unprivileged
user namespaces are also restricted by default on recent Ubuntu releases.

**A Docker `--internal` network with the gateway attached to two networks.** The gateway would
then have a real route to the host and beyond, and isolation would rest on the runtime's
firewall rules, which differ between Docker Engine, Docker Desktop and Podman. Sharing a
namespace that has only a loopback interface depends on no rule at all.

**Host-binary and container execution side by side.** Two code paths for every engine, and the
host path cannot be isolated, so the network engines would still be blocked on it.

**Embed engines as Go libraries.** Rejected in ADR-0005 for Nuclei and unchanged: the dependency
surface, documented global state and the upstream warning about running it as a service.

**Ship prebuilt gateway binaries in the repository** to avoid publishing an image. Committed
binaries are unreviewable; an image built by the release workflow from reviewed source is not.

## Consequences

Easier: Nuclei and ZAP run again, inside the same boundary as native checks; ZAP and Nuclei scan
signed-in surface without holding a credential; two runs on the same registry are comparable;
adding an engine is a registry entry, an adapter and its tests.

Harder: engines need Docker or Podman; the first install downloads images; the gateway image is
one more thing to release.

Breaking: the `executable` setting of `engines.*` is removed and refused with a migration
message. Configurations that enabled Nuclei or ZAP now get them, within the profile.

Accepted: a compromised image is trusted within its container. It has no network, no
credential and a read-only view of what was mounted, which is the extent of what it can harm.
A rule that needs a protocol the gateway does not relay (raw TCP, DNS, out-of-band callbacks)
fails inside the engine and its class is reported as not assessed.
