# ADR-0028: Finding identity, the weakness-class catalogue, and two session and restoration fixes

- **Status:** Accepted
- **Date:** 2026-12-16
- **Fixes:** D7, D8, D9 (through T1), D11, D12 of the [adversarial assessment](../research/adversarial-assessment.md)

## Context

Four defects share one property: the report, or the target, ends up in a state nobody
asked for, without anything saying so.

- **D7.** A finding's id was `check:operation`. Injection confirmed in two parameters of one
  operation was one finding, so fixing one parameter read as fixing both, and `verify`
  could address the wrong one. The SARIF fingerprint hashed the same pair.
- **D8.** A suspected finding was SARIF `kind: open` with `level: error` or `warning`.
  SARIF 2.1.0 §3.27.10 requires `level: none` for any kind but `fail`. Consumers rank and gate
  on `level`.
- **D9.** `classesNotAssessed` came from a hand list of twelve classes plus a separate map of
  three checks. Whole classes were never named, and a check's CWE strings could drift from
  the list.
- **D11.** A login identity kept only the cookies its sign-in set. Laravel reissues its session
  and XSRF cookies on every response, so every later request carried a value the target had
  replaced. The session looked expired, the identity signed in again until its budget ran
  out, and the affected results were withdrawn.
- **D12.** After a cross-owner write landed, restoration sent the operation's own method with
  only the changed fields. For a PUT, which replaces the resource, that blanked every other
  field, and the verification (which checked only the changed fields) called it restored.

## Decision

1. **A finding's id is check, operation, the identity that made the request when it is not
   the anonymous caller, then the input the finding is about** (`model.Finding.Parameter`, set
   by the injection checks as `<location> parameter <name>`). `verify` reproduces a finding
   only when the re-run finds the same input vulnerable; another input of the same operation
   is another finding. An injection check still stops at the first input it confirms on an
   operation, so within one run an operation carries at most one finding per check: a second
   vulnerable input is reported once the first is fixed. Reporting every input in one run
   changes the check contract and is planned with body injection (batch 2). A finding with neither keeps
   its old `check:operation` id. Ownership findings keep their own id (check, resource,
   attacker), which already distinguished them. The SARIF partial fingerprint is the id's
   hash under a new key, `sulayiFindingId/v2`. The key changes because the value changes
   meaning: a consumer sees every Sulayi alert once as new, instead of seeing old alerts
   silently re-associated. The report gains `parameter` and becomes
   `sulayi.report/v1alpha3`.
2. **An open SARIF result has `level: none`.** Its severity stays in the result's
   properties and on the rule.
3. **`internal/catalog` is the one list of weakness classes.** Each class names its CWE, its
   OWASP item, its WSTG tests, the checks that assess it, and what those checks leave out
   (`Partial`). Classes whose extent depends on what a run declares (object- and
   function-level authorization) are `RunQualified`: always listed, then qualified by the
   engine with what was verified. `classesNotAssessed` is computed from it. The scanner
   adapters take their capability labels from it. `docs/coverage.md` is generated from it.
   Three tests keep it honest: every check the CLI registers, read from the list it builds,
   is in a class; every CWE a check claims is a class that lists it; and the generated
   document equals the catalogue.
   A class leaves the list only when a check covering it *executed*; a partly covering check
   leaves the class in the list, saying what was not tested. This is stricter than before,
   when the four injection classes and CORS left the list outright although only GET query
   and path parameters were tested.
4. **A login identity takes in the cookies its own origin sets, as a browser would**
   (`httpx.Request.OnSetCookie`). The client calls it with the response's raw `Set-Cookie`
   values only for a request bound to an origin (`BoundOrigin`), and redirects are never
   followed, so a cookie is only ever taken from the origin the session belongs to. Each value
   is registered with the redactor before the response is captured. A new value replaces the
   old, an expired one is dropped, and the CSRF header follows its cookie. The callback is
   tied to the session that sent the request: one that arrives after the identity has signed
   in again is discarded, so an old session's cookies cannot overwrite a new one. A bearer
   session takes in nothing.
5. **A cross-owner PUT is restored from the owner's full prior representation.** Before the
   non-owner's PUT is sent, the owner's view is read whole and unredacted through
   `Control.Relay`. That read is GET-only in every profile, never evidence, and held only
   while the check runs. The PUT is not sent if the snapshot cannot be taken, if no request
   schema declares writable properties, or if those properties do not include every
   mutated field. A write that could not be undone is not attempted. The restoration PUTs that representation, unwrapped from a
   single envelope (`{"data": {...}}`). It is limited to the writable properties of the
   operation's request schema when one is declared, so a server-managed `id` is not sent
   back. It is verified field by field against another unredacted read. PATCH and POST
   restore as before.

## Alternatives considered

- **Keeping the `sulayiFindingId/v1` key with the new value.** Rejected. Consumers would
  silently re-associate alerts whose meaning changed. A new key makes the change visible once.
- **Putting the parameter into the id only for injection checks, by convention in each
  check.** Rejected in favour of one field the engine reads. Every check that tests inputs one
  at a time gets the same identity rule.
- **Restoring a PUT from the redacted before-read.** Rejected. Evidence masks exactly the
  values a write-back needs, and restoring from it would write redaction placeholders into the
  owner's resource.
- **Following the cookie jar of `net/http`.** Rejected. Its scoping is per URL, and the
  identity's session is already scoped to one origin by `BoundOrigin`. A second jar would be
  a second place session state lives.

## Consequences

- Finding ids and SARIF fingerprints change once, with the report's schema version.
- `classesNotAssessed` is longer and more qualified. A report is more honest about what one
  run did not look at, and a reader sees more lines.
- A cross-owner PUT test costs up to two more owner reads. A PUT whose resource cannot be read
  whole, or that has no request schema (often the case for one found by crawling), is now
  blocked (`no_oracle`) instead of risked.
- WSTG identifiers follow the guide's current edition. Moving to a different edition is an
  edit to the catalogue and a regenerated document.
- Residuals, accepted at their size:
  - Cookies from concurrent responses of one identity are applied in arrival order. On a
    target that issues a new session id on every response, a late reply can restore a
    replaced value. That costs a re-authentication, bounded by `MaxReauthentications`.
    Laravel re-encrypts the same session and is unaffected.
