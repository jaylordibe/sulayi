# Releasing

## What a release is, here

A git tag, a GitHub release carrying the notes, and the gateway image the external engines
reach a target through ([ADR-0030](../adr/0030-engines-in-containers-behind-sulayis-client.md)),
published to `ghcr.io/jaylordibe/sulayi-gateway` and pinned by digest in the source.

**No binaries are published, and that is a decision rather than an omission.** The
documented install path is `go install`, which builds from source at a verified module
version — the Go module proxy and checksum database already provide integrity, and the
resulting binary is reproducible by anyone. Publishing binaries would add a signing story,
a checksum story, a multi-platform build matrix and a supply chain to defend, in exchange
for saving users one command they already have the toolchain for.

If that changes — if users appear who cannot install Go — binaries can be added later
without invalidating anything here. Adding them now would be release infrastructure built
for an audience that does not yet exist.

Version numbers come from the tag. `go install module@vX.Y.Z` records the version in the
binary, `sulayi version` reports it, and every report embeds it. The one edit to the source a
release needs is the gateway image's digest, in `internal/gateway/image.go`.

## Procedure

The steps are in [CONTRIBUTING.md, Releasing](../../CONTRIBUTING.md#releasing), and nowhere else.
