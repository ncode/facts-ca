## Context

Facts exposes Puppet's `clean` operation through three surfaces, but the
operation currently has two implementations. `(*ca.CA).Clean` only removes the
signed certificate and pending CSR, while the HTTP handler and the offline
server CLI call `Revoke` and then `Clean` themselves. This creates both a
semantic gap for direct Go callers and a synchronization gap: policy autosign
can issue a certificate after the adapter's `Revoke` observes no signed
certificate but before its `Clean` deletes the newly issued certificate.

`internal/castore.CA` already owns the cadir state and serializes mutations with
one per-instance mutex. Policy submission deliberately releases that mutex
while an external policy executable runs, then reacquires it and verifies that
the pending request still exists before signing. The clean lifecycle therefore
belongs at the store boundary, where the complete observation, optional
revocation, and deletion sequence can share that mutex.

This placement follows ADR 0003, which keeps `castore` as internal
implementation behind the public CA facade, and preserves ADR 0010's explicit
unlock-during-policy-execution ordering. ADR 0008 permits the pre-1.0 Go API
behavior correction while requiring the Puppet wire and binary CLI contracts
to remain frozen.

## Goals / Non-Goals

**Goals:**

- Give `(*ca.CA).Clean` one meaning on every surface: revoke a signed
  certificate if necessary, then remove the signed certificate and pending CSR.
- Serialize that lifecycle with policy approval within one loaded CA instance.
- Preserve safe failure ordering: do not remove a signed certificate when
  revocation fails, and leave it revoked and present if later deletion fails.
- Skip CRL access for pending-only cleanup and keep already-revoked cleanup
  idempotent without rewriting the CRL.
- Preserve existing HTTP, remote-client, and offline-CLI routes, statuses,
  messages, and exit behavior.
- Cover the lifecycle and its failure boundaries with deterministic tests.

**Non-Goals:**

- Providing transactional filesystem rollback or coordination between multiple
  processes or separately opened CA instances.
- Adding a public deletion-only escape hatch, a storage interface, another
  package seam, or new configuration.
- Folding `internal/castore` into `ca`; the store remains the cohesive owner of
  cadir persistence and synchronization.
- Repairing CRLs that already contain duplicate entries or changing the CRL
  representation.
- Adding a `clean` action to `facts-ca-cli` or changing the Puppet CA v1 wire
  contract.

## Decisions

### The store owns the complete lifecycle under its existing mutex

`internal/castore.CA.Clean` will acquire `CA.mu` once and keep it while it
observes the signed certificate, revokes it when present, and removes the
artifacts. The existing revocation logic will be factored into a private helper
that requires the mutex to be held. Public `Revoke` acquires the mutex and calls
that helper; `Clean` calls it while already holding the same lock.

The facade will continue to delegate to the store. This keeps synchronization
with signing and policy approval at the component that owns both the files and
the lock.

Calling public `Revoke` and then deletion from `ca.Clean` was rejected. Those
calls necessarily release the store mutex between operations and retain the
autosign race this change exists to close. Adding a second facade lock was also
rejected because it would not synchronize with store-owned policy signing.

### Absence is distinguished from a real revocation failure

Clean will first determine whether a signed certificate exists. If none exists,
it will remove a pending request without reading the CRL. This makes
pending-only cleanup succeed even when the CRL is missing or corrupt.

If a signed certificate exists, clean will run the same revocation logic as
`Revoke`. An already-listed serial is success without a CRL rewrite. Every
other certificate-read, CRL-read, or CRL-write failure is returned as
`revoke: <cause>`, and deletion does not begin. The prefix preserves the
offline CLI's current diagnostic after its orchestration is removed.

If neither a signed certificate nor a pending request exists, clean returns
`ca.ErrNotFound`. A second clean after a successful first clean therefore uses
the existing missing-name behavior.

### Deletion is ordered so the safety evidence is retained on failure

After successful revocation, clean removes any pending request before removing
the signed certificate. The signed certificate is the last artifact removed.
Consequently, a real deletion failure leaves a signed certificate available as
evidence and its serial already present in the CRL. Clean returns the deletion
error and does not attempt to roll the CRL back.

This is intentionally a safe partial state rather than a filesystem
transaction. Rolling revocation back could make an already-observed certificate
valid again, while removing the certificate first could lose the evidence that
the successfully revoked serial belonged to that name.

### Adapters delegate once and retain their existing translations

The HTTP `DELETE certificate_status` handler and the offline server `clean`
action will each call the canonical clean operation once. The handler will keep
mapping `ErrNotFound` to HTTP 404, other errors to its generic HTTP 500 path, and
success to HTTP 204. Successful and not-found response bodies remain empty and
`not found\n`, respectively; the generic failure body remains
`internal server error\n` and never exposes the revocation cause.
`ca.Client.Clean` will remain a DELETE client, accept HTTP 200 or 204, and keep
its exact `server returned <status>` errors. The offline CLI will keep its exact
`<name>: cleaned\n` success output and its `clean <name>: <error>` fatal
diagnostic; the canonical operation supplies the existing `revoke:` context.

No route, DTO, flag, or exported deletion primitive is added.

### The concurrency guarantee is per loaded CA instance

Holding the store mutex makes the outcome deterministic relative to policy
approval using the same store instance:

- if clean removes the pending request first, the policy's post-execution check
  observes that removal and does not sign; or
- if policy signing completes first, clean observes the signed certificate,
  revokes it, and then removes it.

The result cannot be a certificate issued and then deleted without revocation.
The mutex is not a cross-process lock, consistent with the existing
single-writer limitation. Clean holds it only across local file, parsing, and
CRL-signing work; it never holds it while executing a policy process.

Tests will use deterministic coordination in the existing policy helper-process
harness to pin both serialized outcomes. In the clean-wins case, policy pauses
after request storage, clean removes the request, and resumed approval must not
sign or touch the CRL. In the signing-wins case, approval finishes first and
clean must record the captured issued serial before removing the artifacts.
Together with the signed-clean regression and inspection of the mutex scope,
these cases reject the unsafe middle state without adding a production hook
solely to recreate the old two-call gap. The tests will not depend on sleeps or
probabilistic repetition.

### Tests freeze the lifecycle matrix at each public boundary

Tests will cover pending-only, signed, already-revoked, missing, repeated,
corrupt-CRL, missing-CRL, revocation-write failure, deletion failure, retry
after deletion failure, and both coordinated policy outcomes. Facade,
handler/client, and offline-CLI tests will assert the exact status codes, bodies,
accepted client statuses, output lines, and error substrings. Store tests will
assert CRL membership and artifact presence, including byte-for-byte CRL
stability for pending-only, already-revoked, and deletion-retry cases.

## Risks / Trade-offs

- **Direct Go behavior changes.** A caller that used `Clean` as raw deletion can
  now receive CRL errors. This is the intended correction for the pre-1.0 API
  under ADR 0008; no unsafe public escape hatch will be introduced.
- **The mutex is held for more local work.** Clean now includes CRL parsing and
  signing inside the critical section. The work is bounded local I/O and crypto,
  and no external policy execution occurs while locked.
- **Filesystem mutation is not transactional.** A deletion error can leave a
  revoked certificate present. Ordering the signed certificate last makes this
  partial state safe and observable, and tests will freeze that guarantee.
- **Separately opened stores can still race.** The change deliberately preserves
  the documented single-writer model rather than introducing a cross-process
  locking protocol.
- **Adapter diagnostics could drift during deduplication.** Literal HTTP,
  client, and CLI assertions will guard the established behavior.
- **A concurrency regression test could become flaky.** Explicit helper-process
  coordination will establish the interleaving instead of timing assumptions.

## Migration Plan

1. Add failing store and facade tests for the lifecycle and failure matrix,
   including deterministic policy coordination.
2. Factor the lock-assuming revocation helper and deepen store `Clean` with the
   specified ordering.
3. Replace HTTP and offline-CLI orchestration with one clean call and add
   boundary-level compatibility tests.
4. Run focused race tests, the full Go test suite, and the repository's standard
   validation gates.

No cadir or data migration is required. Rollback is a code revert; CRL entries
written by successful clean operations remain valid revocations and require no
cleanup.

## Open Questions

None.
