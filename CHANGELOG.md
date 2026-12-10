# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[semantic versioning](https://semver.org/) — with the caveat that, before 1.0, output
schemas may change between minor versions. Each schema carries its own version string so a
consumer can detect a change rather than misparse.

A version's section is written when that version is released; see
[Releasing](CONTRIBUTING.md#releasing).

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

[0.2.1]: https://github.com/jaylordibe/sulayi/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/jaylordibe/sulayi/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jaylordibe/sulayi/releases/tag/v0.1.0
