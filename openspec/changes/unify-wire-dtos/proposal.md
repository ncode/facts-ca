## Why

The certificate-status wire DTO is declared twice: `capi.CertStatus`
(`internal/capi/capi.go:45-58`) and `ca.Status` (`ca/handler.go:21-32`) are the
same 10-field struct with identical JSON tags, joined by the hand-written
copier `statusFromInternal` (`handler.go:44-57`, called at `handler.go:183`,
`ca.go:144`, `ca.go:155`). `capi.DesiredState` (`capi.go:62-66`) is dead —
zero references repo-wide — because `ca/handler.go:36-40` redeclared it.

An adversarial review sharpened two things the original finding got wrong:

1. **Nothing guards the JSON keys today.** The comment at `ca/handler.go:43`
   ("the JSON tags are identical, so ./interop.sh guards against drift") is
   false: `interop.sh` never exercises any `certificate_status` route, and the
   Go tests decode responses into the same struct under test (self-referential).
   `e2e.sh:139` greps only a name out of `ca list`. The 10 field names of a
   Puppet-compatible wire format are pinned by **no** gate — that's the real
   defect, worse than the duplication itself.
2. **The twin is deliberate, not accidental.** It implements the accepted
   embeddable-ca requirement "`Statuses()` (returning a public status type,
   not an internal one)" from the 2026-06-27 toolkit refactor. Deleting the
   copier therefore requires a spec amendment, not just code motion.

## What Changes

- **Single-home `Status`:** the one declaration stays in `internal/capi` (the
  only cycle-free home — `ca` imports `castore` imports `capi`, so the struct
  cannot move into `ca`); `ca` replaces its twin struct with a public alias
  `type Status = capi.CertStatus` (precedent: `ca.StateSigned`/`StateRevoked`
  are already aliases to `capi` constants at `ca/ca.go:227-228`).
  `statusFromInternal` and the conversion loop in `ca.Statuses` are deleted.
- **Single-home `DesiredState` asymmetrically:** delete dead
  `capi.DesiredState`; `ca.DesiredState` (which the handler and CLI already
  use) becomes the sole declaration. No alias needed — `castore` never touches
  it.
- **Add the missing drift guard:** a golden-JSON test that asserts the literal
  wire keys (`name`, `state`, `fingerprint`, `fingerprints`,
  `subject_alt_names`, `dns_alt_names`, `serial_number`, `not_before`,
  `not_after`, `authorization_extensions`, and the `desired_state` request
  keys) against fixed JSON text, not against the struct's own tags.
- **Fix the false comment** at `ca/handler.go:42-43`.
- Wire bytes are unchanged by construction (same tags, same values); the CLI
  and `facts-ca-server` (`main.go:63` prints `ca.Statuses()` rows) keep
  compiling and produce identical output.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `embeddable-ca`: the "Admin operations" requirement is amended — `Statuses()`
  returns the public `ca.Status` type, which SHALL have exactly one underlying
  declaration (a public alias to the shared internal declaration is permitted);
  and a new requirement pins the status/desired-state wire JSON field names
  with a golden test, replacing the nonexistent interop.sh guard.

## Impact

- `ca/handler.go` (delete twin struct + copier, fix comment), `ca/ca.go`
  (`Statuses` simplifies to a direct return), `internal/capi/capi.go` (delete
  dead `DesiredState`; `CertStatus` gains a field-listing doc comment as the
  pkgsite mitigation, since an alias to an internal type renders without
  fields).
- External consumers see the same `ca.Status` name with identical fields;
  `reflect`'s `PkgPath` reports the internal package (accepted; documented in
  design).
- ADR 0003 intact: `capi` stays internal and unimportable; the public surface
  is still the `ca` facade.
- Sequencing: this change lands **before** `add-ca-admin-client`, whose client
  method signatures use `ca.Status`/`ca.DesiredState`.
- Gates: `./e2e.sh`, `./interop.sh` byte-unchanged; the new golden-JSON test
  becomes the real drift guard; standard CI gates.
