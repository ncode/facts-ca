## Why

`Clean` currently has three meanings: the public `*ca.CA` method deletes files
without revoking, while the HTTP and offline CLI adapters each remember to
revoke first. Direct library callers can therefore remove a signed certificate
without recording its serial in the CRL, and the two-call adapter sequence can
race with policy autosign between `Revoke` and deletion.

## What Changes

- **BREAKING (Go API behavior only)**: `(*ca.CA).Clean(name)` becomes the
  canonical Puppet clean lifecycle operation: revoke a signed certificate, then
  remove its certificate and pending CSR.
- Serialize state observation, revoke-if-signed, and artifact deletion under one
  loaded CA's existing store lock so policy autosign cannot issue an unrevoked
  certificate between those steps.
- Keep pending-only cleanup independent of CRL health; a missing signed
  certificate means there is nothing to revoke, not that cleanup failed.
- Make already-revoked cleanup idempotent and avoid adding or rewriting a
  duplicate CRL serial.
- Abort deletion on every real revocation failure. If revocation succeeds and a
  later deletion fails, return that deletion error and leave the certificate
  present but revoked.
- Replace the duplicated HTTP-handler and offline-CLI orchestration with one call
  to the canonical CA operation while preserving exact HTTP, `ca.Client`, and
  CLI behavior.
- Add facade, handler/client, CLI, failure, and policy-race tests for the complete
  lifecycle matrix.
- Do not add a deletion-only public method, storage interface, cross-process
  lock, or new package seam; `internal/castore` remains the cohesive cadir
  implementation behind `ca`.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `embeddable-ca`: make clean a single serialized revoke-if-signed-and-delete
  operation across direct, HTTP, remote-client, and offline-CLI use.

## Impact

- Affects `ca.Clean`, CA handler deletion, offline server cleanup,
  `internal/castore` locking/revocation helpers, and their tests.
- Direct Go callers that relied on deletion without revocation will now revoke
  and may receive CRL read/write errors. The library is pre-1.0 and ADR 0008
  permits this behavior correction.
- Puppet CA v1 routes, HTTP status/error bodies, `ca.Client` routing and accepted
  statuses, CLI flags/output/exit behavior, cadir layout, and dependencies remain
  unchanged.
- Validation found GO-2026-5856 in Go 1.26.4's `crypto/tls`; the same candidate
  raises the module minimum to the fixed Go 1.26.5 release.
