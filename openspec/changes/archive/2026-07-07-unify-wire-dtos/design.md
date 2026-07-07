## Context

Two DTOs cross the `internal/capi` ↔ `ca` seam:

- `CertStatus`/`Status`: produced by `internal/castore`
  (`Status`/`Statuses`, `castore.go:448,458`) as `capi.CertStatus`, translated
  field-by-field into `ca.Status` by `statusFromInternal` (`handler.go:44-57`)
  because ADR 0003 forbids internal types in public signatures.
- `DesiredState`: declared in `capi` (dead, zero references) and again in
  `ca/handler.go:36-40` (live: handler parsing + CLI marshal at
  `cmd/facts-ca-cli/main.go:348`).

The adversarial review established: no gate pins the literal wire JSON keys
(interop.sh never hits `certificate_status`; Go tests are self-referential;
`e2e.sh:139` greps a name); the twin implements an accepted spec sentence
("returning a public status type, not an internal one",
`openspec/specs/embeddable-ca/spec.md:53-55`); and the import direction
`ca → castore → capi` rules out moving the declaration into `ca`.

## Goals / Non-Goals

**Goals:**

- Exactly one declaration per wire DTO; drift becomes impossible by
  construction inside the repo.
- A real drift guard against the *external* Puppet wire contract: literal-key
  golden JSON tests.
- No wire, CLI, or public-API-shape change.

**Non-Goals:**

- No new public package; `capi` stays internal (ADR 0003).
- No change to which routes exist or their semantics.
- Not restructuring `castore`'s return types beyond what single-homing needs.

## Decisions

### 1. `Status` single-homes in `internal/capi`; `ca` exposes a public alias

Decision tree, with the dead ends made explicit:

- *Declare in `ca`, have `castore` return it* — *impossible*: import cycle
  (`ca` imports `castore` at `ca/ca.go:26`; `castore` would need `ca`).
- *Third internal package for shared DTOs* — vacuous: `internal/capi` already
  is the stdlib-only shared leaf whose job is the wire contract.
- *Keep the copier* — keeps the drift surface and the 14-line translator that
  exists only to satisfy a spec sentence this change amends.
- **Chosen**: `type Status = capi.CertStatus` in `ca`. A public alias to an
  internal type is legal Go and fully usable by external modules (field
  access, composite literals, `encoding/json` — the internal-package rule
  restricts import *paths*, not aliased type identity). Precedent already in
  the codebase: `ca.StateSigned = capi.StateSigned` (`ca.go:227-228`) and
  `ca.ErrNotFound = castore.ErrNotFound` (`ca.go:56`).

Accepted costs of the alias, with mitigations:

- pkg.go.dev / `go doc` render `type Status = capi.CertStatus` without a field
  list (internal packages are undocumented) → mitigate with a doc comment on
  `ca.Status` (or on `capi.CertStatus`) enumerating the fields and JSON keys.
- Future methods on `Status` must be declared in `capi` → acceptable; the type
  is a DTO and has no methods today.
- `reflect` `PkgPath` reports `internal/capi` → cosmetic; documented here.

### 2. `DesiredState` is treated asymmetrically

`capi.DesiredState` is verified dead (zero references repo-wide) — delete it.
`ca.DesiredState` becomes the sole declaration; `castore` never consumes it
(the handler interprets desired-state transitions and calls
`store.Sign`/`store.Revoke`), so no alias and no cycle question arises.

### 3. The drift guard is a golden literal-key JSON test

Because interop.sh has zero `certificate_status` coverage and all Go tests
decode into the struct under test, the replacement guard must not derive its
expectations from the struct. Add tests that:

- drive `GET certificate_statuses` through `ca.Handler()` and assert the
  response against a **literal JSON string** containing all 10 keys (with
  `omitempty` fields exercised: `serial_number` as a number,
  `authorization_extensions` populated and absent);
- assert the `desired_state` request body keys literally (`desired_state`,
  `dns_alt_names`, `cert_ttl` with omitempty behavior) round-tripping through
  the handler's decode path.

This is strictly stronger than today's guard (which is nothing).

### 4. Fix the false comment

`ca/handler.go:42-43` claims interop.sh guards drift; it doesn't. The comment
is replaced by one naming the golden test — this happens in every outcome,
even if the rest of the change were rejected.

## Risks / Trade-offs

- [Alias makes `ca`'s public type resolvable to an undocumented internal
  package] → doc-comment field listing; the golden test pins the JSON contract
  independently of documentation.
- [A future contributor "cleans up" the alias back into a struct, silently
  reintroducing the twin] → the amended spec requirement states the
  single-declaration rule; the golden test still protects the wire.
- [Spec conflict with the archived toolkit-refactor decision (task 2.4
  "re-home the public status + desired-state DTOs")] → explicitly amended in
  this change's spec delta; the public *name* `ca.Status` survives, which is
  what that decision protected.
- [Hidden consumers of the deleted `capi.DesiredState`] → verified zero
  references at HEAD; `go build ./...` re-verifies at apply time.

## Migration Plan

Single PR, sequenced **before** `add-ca-admin-client`. External consumers are
unaffected (`ca.Status` keeps its name, fields, and JSON behavior). Rollback is
`git revert`. Acceptance: golden-JSON tests green, `./e2e.sh` and
`./interop.sh` byte-unchanged, standard CI gates.

## Open Questions

None — homing, asymmetry, and guard mechanism were settled by the review.
