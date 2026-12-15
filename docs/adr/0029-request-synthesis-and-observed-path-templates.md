# ADR-0029: Request synthesis and observed path templates

- **Status:** Accepted
- **Date:** 2026-12-16
- **Implements:** F2 (request synthesis) of the [adversarial assessment](../research/adversarial-assessment.md), for record creation; observed-path templating deferred from [ADR-0027](0027-request-shapes-in-the-surface-model.md)

## Context

[ADR-0027](0027-request-shapes-in-the-surface-model.md) put request bodies and their schemas
into the surface model, but nothing used them yet. A record recipe ([ADR-0022](0022-authorization-across-accounts-and-roles.md))
still had to spell out every field of its creation body. Writing a body by hand, per
operation, is the cost that keeps write-side testing out of reach.

Observed operations (HAR and browser) were kept as concrete paths: `/api/notes/5` and
`/api/notes/7` were two operations. A record fixture or an access rule could not address
either, because both describe `/api/notes/{id}`. So a surface with no specification never got
ownership tests, whatever records were configured.

## Decision

1. **`internal/synth` completes a JSON body from its request schema.** Values come in order of
   authority:
   1. the operator's own values;
   2. the schema's example, then its default;
   3. its first enumerated value;
   4. a value generated from type and format.

   Only required properties are filled, so the result is the smallest body the schema calls
   valid. A read-only property is never sent. A schema that marks nothing required has
   usually left `required` out, so its writable top-level properties are filled instead,
   leaving out any that cannot be. A body with nothing in it is never proposed.

   A specification's value is taken only when it has the property's type and could reach
   nobody: no address, URL or host name, and no whole-object example. Documentation
   examples are often real addresses, and the application may write to them.

   A property that says whose a record is or what it may do is never filled from the
   specification: `ownerId`, `userId`, `tenantId` and the like, `role`, `permissions`,
   `isAdmin`. Its example or first enum value would create a record owned by, or privileged
   as, someone the run does not control. The operator gives it, usually as
   `{ self: true }`.

   A body is bounded: at most 256 synthesized fields, and no generated string longer than
   1024 characters. A schema asking for more is refused, not met.

   Generated strings carry a per-body random marker (`sulayi-<marker>`), so created data is
   recognisable and two identities do not collide on a unique field. Formats that usually
   name something unique (email, uuid, hostname, URI) always use a generated value, never
   the specification's one example. Hosts and addresses come from the ranges reserved for
   documentation (RFC 2606, RFC 5737), so nothing synthesized points anywhere real.

   Synthesis refuses rather than guesses. If a property's pattern or length admits no
   generated value, its schema was cut short by the parser, or its type is undeclared, the
   property is named. The operator then gives it a value.
2. **Synthesis writes only through the record lifecycle.** Its first consumer is record
   creation: `records[].create.body` becomes optional when the surface declares the creation
   POST's request schema, and the fields it leaves out are synthesized. Nothing else about a
   record changes:
   - the operator still declares where it is created and how it is deleted;
   - the guard still grants that exact body and that deletion;
   - the safe profile still creates nothing;
   - cleanup is still verified by reading the record again.

   Only a declared request schema is synthesized from. A body shape seen in a recording
   (`Body.Observed`) has names and types and nothing required. It says what a front end once
   sent, not what the creation needs.

   **The baseline obligation is the creation itself.** A synthesized body is a proposal until
   the application accepts it (2xx). A refused one creates nothing. The record is reported
   as not created, "no valid baseline", with the synthesized fields named. A recipe with no
   body and no schema sends nothing.
3. **Observed id segments become path parameters.** A numeric segment or a 24-digit hex object
   id in an observed path becomes `{id}` (then `{id2}`, and so on). The value first seen is
   kept as the parameter's example. A UUID is not templated: the existing token rule drops any
   observed path carrying one, because a UUID in a path is as often a capability as an id.
   That rule is unchanged. Form actions the browser renders are templated the same way. A page
   loaded at two ids stays an operation if any load of it was not the application's fallback
   page.
4. **One value source for path parameters, outside ownership** (`synth.PathValues`). The
   missing-authentication check, the injection checks and `verify` take the first fixture that
   binds, then the value the observer recorded (`Parameter.Observed`). Before
   templating, that concrete path was the operation, so it stays addressable. A
   specification's example is never used: it names a record that may not exist, or someone
   else's. Only the observer sets the observed value, so a specification's parameter that a
   recording merged into carries none. Ownership checks still require a fixture, because an
   observed value has no known owner.

   An exclusion or state-changing rule written against a concrete path
   (`DELETE /api/orders/17`, as earlier runs named an observed route) matches the operation
   whose template the path fits. Matching more widely only ever excludes more.
5. **A recipe keeps an observed path parameter's value** (`parameters[].observed` in the
   report's recipe; the report becomes `sulayi.report/v1alpha4`). It is the id that used to sit inside the recipe's concrete path, so
   `verify` stays able to re-run the finding without discovery. No other value is kept, and
   specification schemas still are not.

F2's second source of values, "values captured from Sulayi-created records and responses (IDs,
foreign keys)", is deferred. Until it exists, a foreign key is given by the operator, and an
authority field always is.

## Alternatives considered

- **Synthesizing bodies for every write operation, not only record creation.** Rejected for
  now. A synthesized write outside the record lifecycle creates data nothing will remove.
  Body injection and write-side checks (batch 2) will consume synthesis through records and
  scenarios, which already own cleanup.
- **Satisfying arbitrary patterns by generating from the regular expression.** Rejected. A
  generator is a large dependency for a case a one-line operator value settles, and its output
  rarely means anything to the application. A few neutral candidates ("1", "1.00", "a", "A")
  cover the common numeric and code shapes.
- **Using a specification's path-parameter example as a fallback.** Rejected. An observed value
  is one the user's own front end sent. A specification's example is documentation.
- **Templating every segment that contains a digit.** Rejected. `v2`, `2fa` and dated paths are
  routes, not ids. Two shapes cover the frameworks measured.

## Consequences

- On the crAPI specification, 24 of 24 request bodies are kept, and synthesis fills 22 of its
  22 JSON bodies (measured 2026-12-16, crAPI `develop`). That measures what synthesis can fill. Whether crAPI *accepts* those bodies is
  measured by the reference workflow, which the maintainer triggers.
- Observed operations change id (`GET /api/notes/{id}` rather than `GET /api/notes/5`), and the
  concrete id no longer appears in operation ids or the ledger.
- A recipe can now carry an observed id value. That value was already in the concrete path the
  recipe recorded before.
