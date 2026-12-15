# ADR-0027: Request shapes in the surface model

- **Status:** Accepted
- **Date:** 2026-12-16

## Context

The surface model knew an operation's method, path and parameter names, and nothing
about what a valid request looks like. The OpenAPI parser kept no `requestBody`, no
parameter schema and no security scheme, and resolved `$ref` only for
`#/components/parameters` ([adversarial assessment §1, F1](../research/adversarial-assessment.md#f1-surface-model-with-request-bodies-and-types-foundation)).
Every write-side capability on the roadmap — mass assignment, injection in bodies,
function-level writes, request synthesis — needs that shape first. Swagger 2.0, still
common in Laravel and Java code bases, was refused outright.

## Decision

1. **A small internal schema subset, not a JSON Schema engine.** `model.Schema` keeps
   type, format, enum, required, properties, items, numeric and length bounds, pattern,
   nullable, `readOnly`, `writeOnly`, example and default — what building a valid
   request and recognising a server-owned property need. `model.Operation.Body` maps
   media types to schemas; `model.Parameter.Schema` types a parameter.
2. **One local `$ref` resolver** (`internal/openapi/resolve.go`) serves parameters,
   request bodies, schemas and security schemes. Only `#/` pointers resolve; every other
   reference is refused and recorded, as before. Reference chains are bounded by depth,
   cycles end in a node marked `Truncated`, nesting is bounded, and converted schema
   references are memoised. Every element conversion produces — schema nodes,
   properties, enum and required entries, parameters, media types, security requirements,
   operations, `allOf` merges — is charged to one work budget per document, each time a
   reference expands it, and the whole conversion runs under the 15-second deadline. A
   document over either is **refused**, not half-read: references to whole path items or
   request bodies, which the schema memo does not cover, cannot multiply work past it.
   Paths and methods are walked in sorted order, so the result is the same on every run.
   `allOf` is merged; `oneOf`, `anyOf` and a multi-type 3.1 `type` keep their first
   alternative and the run records that the rest were not considered. A `security` value
   that is not a list of objects is recorded as unstated with a warning, never as the
   empty list that would declare the operation public.
3. **Swagger 2.0 is converted, not parsed twice.** `convertSwagger2` rewrites the
   decoded 2.0 tree into the 3.0 shape — body and form parameters into a request body,
   inline parameter types into schemas, security definitions into schemes, host and base
   path into a server — and the same parser runs, under the same budget. The document's
   host is replaced by the target's exactly as a 3.x server URL is. `consumes` is
   de-duplicated and capped at eight media types, because each one copies the body.
4. **Observed bodies contribute a shape, never a value.** A HAR entry's `postData` and a
   request the browser intercepted contribute the media type and, for JSON or a
   URL-encoded form, property names and JSON types. A key that reads as data (an e-mail
   address, a token, mostly digits) makes the whole object a map with no names kept. A
   declared body always wins over an observed one.
5. **Security schemes stop at the parser for now.** `Result.SecuritySchemes` is parsed and
   tested; nothing downstream reads it until the session and token checks (A5) do.
6. **Recipes do not carry schemas.** A finding's recipe names the operation's inputs;
   storing the specification's schema graph in every recipe would multiply its size for
   no reader.

The same batch fixes four defects the assessment found in what exists:

- **D5** — the undocumented-path rows are computed after the crawler and the browser
  have added operations, so a path is never both an operation and an untested candidate.
- **D6** — a document at a guessed well-known path that cannot be parsed no longer
  aborts a run that has another source; the terminal warns and the report records it. A
  document the operator named still aborts, and so does a guessed one when nothing else
  can supply the surface.
- **D13** — `scope.allowPrivateAddresses` covers the target and hosts listed exactly in
  `scope.include`, never a host matched only by a wildcard
  ([ADR-0008](0008-scope-is-the-authorization-boundary.md)).
- **Redaction by JSON key** — evidence values under keys that name a secret (password,
  token, secret, API key, card number and their compound forms) are replaced, lexically,
  so evidence keeps its bytes and member order, and a body cut at the evidence limit is
  still redacted — including the string the cut landed in. Payment card numbers (issuer
  prefix and Luhn) are redacted in text and in JSON strings; a bare JSON number is left
  alone, because it is an identifier and replacing it would leave the body unparseable for
  the checks. Registered secrets are also caught in unpadded and URL-safe base64. Not
  covered: a secret under a sensitive key whose value is an object or an array, JSON
  embedded inside a JSON string, and keys with spaces or brackets. Value-based redaction
  of registered and learned credentials still applies to all of these.

## Alternatives considered

- **kin-openapi or libopenapi.** Rejected again for the reasons in
  [dependencies.md](../dependencies.md): their loaders resolve external references,
  which is a second unguarded network and filesystem client, and we map away from their
  AST anyway.
- **A full JSON Schema implementation.** Validation keywords Sulayi never acts on would
  be code to maintain and attack surface to defend, for nothing a check uses.
- **Templating observed paths (`/users/42` → `/users/{id}`) in this change.** Deferred to
  request synthesis: an observed path is addressable today because it is concrete, and
  templating it needs a source of path values that is not a fixture, which synthesis
  introduces. Templating first would have made those operations untestable.
- **Decoding bodies to redact by key.** Re-encoding changes member order and formatting
  of evidence and fails on a truncated body; the lexical form does neither.

## Consequences

- Operations carry enough to build a request. Nothing sends one yet: no check reads
  `Body` in this change, so no new request is possible and no profile changes.
- The parser has more attack surface; its bounds are tested
  (`openapi.TestReferenceAmplificationIsBounded`, `openapi.TestReferenceCyclesAreCut`,
  `openapi.TestSchemaFanOutIsBounded`, `openapi.TestExternalSchemaRefsAreRefused`,
  `openapi.TestParsingIsDeterministic`).
- A schema graph shares nodes and a memoised node reused deeper can exceed the depth
  limit by its own height. No code walks `Body` yet; whatever first does must bound its
  own depth and never serialise a `Schema` directly.
- A HAR's request bodies are now read into memory, briefly, to take their shape. No
  value is kept (`discovery.TestBodyShapeKeepsNamesAndTypesNeverValues`).
- Key-based redaction can hide a value a finding would have shown. That is the intended
  trade: the key and the shape remain, and the value was a secret.
- A local target that also lists a wildcard host can no longer reach a private address
  through it; list the host exactly if that is intended.
