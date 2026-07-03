## Why

A deep code review (10 independent reviewers plus an adversarial Codex pass)
found three defects that break the CA's core guarantees and a tail of
robustness and interop bugs. The three that matter most:

1. **Fingerprint pinning does not bound trust.** When `Config.CAFingerprint` is
   set, `agent.Enroll` fingerprints only the first PEM block of the fetched
   `/certificate/ca` body but then trusts every certificate in that body as a
   root. A man-in-the-middle on the (deliberately unverified) bootstrap fetch
   can return `[real CA, attacker CA]`: the first cert matches the pin, and the
   attacker's CA silently becomes a trust anchor. This violates ADR 0009's
   "the fetched CA is accepted only if its fingerprint matches".

2. **A corrupt CRL silently un-revokes everything.** `readRevokedLocked` returns
   `nil` on any read/decode/parse failure, so the next `Revoke` rewrites
   `ca_crl.pem` with only the new serial and drops every prior revocation;
   status reporting shows revoked certs as `signed`. A non-atomic CRL write is a
   realistic way to produce the corruption that triggers this.

3. **Revocation is not enforced at the handshake.** The server and the agent
   `Identity` mTLS configs consult no CRL, so a revoked certificate keeps
   authenticating on every route (including the admin API). With 5-year default
   lifetimes and the documented "any CA-signed client cert is admin" model,
   revoke is the only way to cut off a compromised node — and it does nothing
   for live connections. This is the documented limitation turning out to have
   worse impact than stated, which SECURITY.md puts in scope.

The remaining findings are durability (non-atomic writes of `serial`, CRL,
signed certs, and the agent ssldir can corrupt CA state on crash/ENOSPC),
missing HTTP timeouts, swallowed errors, and CLI/server UX and interop papercuts.

Behaviors that match a documented "Known simplification" (all-or-nothing
autosign, self-asserted trusted facts, the unlocked `serial` file, "any
CA-signed cert" admin authorization) are out of scope and are not changed here.

## What Changes

- **Bind pinned trust to the verified certificate.** After the pin/fingerprint
  check, trust and persist exactly that one certificate, never the rest of the
  fetched body.
- **Never lose revocation state.** `readRevokedLocked` returns an error;
  `Revoke`, `Status`, and `Statuses` fail loudly on an unreadable/corrupt CRL
  instead of proceeding from an empty list.
- **Enforce revocation at the TLS handshake.** The standalone server and the
  agent `Identity` reject a presented client/peer certificate whose serial is on
  the current CRL.
- **Make durable cadir and ssldir writes crash-safe** via a temp-file +
  fsync + rename helper (serial, CRL, signed certs, server leaf, agent
  key/cert/CA/CRL/CSR), and publish `Init`'s "already initialized" sentinel last.
- **Bound and observe autosign policy execution:** set `cmd.WaitDelay` so a
  policy that leaves a descendant cannot outlive its timeout, and log policy
  denials and errors (with the already-captured bounded stderr) per ADR 0010.
- **Harden the standalone server:** Read/Write/Idle timeouts; generic 500s that
  don't leak cadir paths; reject the reserved certname `ca`; bound certname
  length so `<name>.pem` fits a filesystem component; re-mint a cached server
  leaf that no longer covers the requested hostnames; surface real `Revoke`
  errors before `Clean`.
- **Make `pki` CRL numbers monotonic** and the validity backdate a bounded,
  configurable skew.
- **Fix CLI/server papercuts:** lowercase the default certname, reject unknown
  subcommands/flags and malformed flag values, correct `signd`/`cleand`, make
  `-h` exit 0 without an ERROR line, send the admin JSON body as
  `application/json`, and print `mtls` diagnostics to stderr.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `agent-enrollment`: pinned trust is bound to the verified certificate; the
  identity transport can reject revoked peers; the agent store preserves an
  existing key on read failure and writes durably.
- `embeddable-ca`: revocation is enforced at the handshake and never silently
  lost; durable cadir writes are crash-safe; the standalone server bounds
  request time, sanitizes errors, and rejects reserved/oversized certnames;
  autosign policy execution is bounded and observable.
- `pki-toolkit`: CRL numbers are monotonic; certificate validity skew is bounded
  and configurable.

## Impact

- Public API: `pki.SignOpts`/`CreateCA` gain a skew field; `ca.Options.Logger`
  is threaded into the store; agent `Identity` gains revocation-aware transport.
  No breaking signature changes are required (new fields default to today's
  behavior except where today's behavior is the bug).
- On-disk format is unchanged; only write *ordering/atomicity* changes, so
  existing cadirs and ssldirs keep working.
- CLI/server: stricter argument handling and corrected output; the `-h` exit
  code changes from 1 to 0.
- Tests: focused unit tests per fix (fingerprint-body trust, corrupt-CRL revoke,
  handshake revocation, atomic-write crash simulation, policy WaitDelay/logging,
  timeouts, certname rules), plus `go test -race ./...`; `./e2e.sh` and
  `./interop.sh` SHALL still pass.
