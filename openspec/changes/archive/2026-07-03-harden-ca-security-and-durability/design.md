## Context

facts-ca is a Puppet-compatible CA: a `pki` toolkit, an embeddable `ca`
library + `facts-ca-server`, and an `agent` enrollment library + `facts-ca-cli`.
The review confirmed the guarantees the project already claims (explicit CA
trust per ADR 0009, honored revocation per SECURITY.md, observable autosign
policy per ADR 0010) are not fully met, plus a set of durability and UX gaps.

This change fixes the confirmed findings without touching the documented "Known
simplifications" and without changing the on-disk cadir/ssldir layout.

## Goals / Non-Goals

**Goals:**

- Make pinned trust mean exactly the pinned certificate.
- Make revocation effective: never silently lost, and enforced at the handshake
  for both the server and agent `Identity` transports.
- Make every durable write crash-safe (atomic temp+fsync+rename).
- Bound and log autosign policy execution.
- Close the durability, timeout, error-handling, and CLI/server UX gaps.

**Non-Goals:**

- No change to the documented simplifications: all-or-nothing autosign,
  self-asserted trusted facts, the cross-process `serial` lock, or "any
  CA-signed cert" admin authorization (a real allowlist is a separate proposal).
- No new autosign modes, no `autosign.conf`, no OCSP.
- No on-disk format change; existing cadirs/ssldirs load unchanged.
- No online CRL distribution / stapling; the server reads its own local CRL.

## Decisions

### 1. Pinned trust is the verified certificate's chain, not an arbitrary body

`obtainCA` currently sets `caPEM = body`, so `AppendCertsFromPEM` trusts every
PEM block — a fetched (or stored) response could smuggle in an extra CA. The pin/
fingerprint identifies the **first** certificate; `validateCABundle` then checks
the response is a single issuer-ordered chain (each certificate signed by the
next) and keeps it intact. This preserves a legitimate CA bundle — puppetserver
serves its issuing CA followed by the self-signed root, and both are needed for
issued leaves to chain — while an unrelated appended certificate (which cannot
have signed the one before it) makes the whole response **fail closed**. The same
validation runs on the disk-reuse paths (`obtainCA` and `loadFromDisk`), so a
tampered `certs/ca.pem` is rejected too. (An earlier attempt to trim to the first
certificate broke real puppetserver interop, which is why the chain is validated
rather than truncated.)

The agent `Identity` also verifies any CRL it loads with `CheckSignatureFrom` the
pinned CA before honoring it, so a forged CRL cannot deny valid peers; a corrupt
or wrongly-signed CRL is ignored (the CA's own handshake check remains the
authoritative gate).

### 2. Revocation state fails loud, never resets

`readRevokedLocked` becomes `readRevokedLocked() ([]pki.RevokedEntry, error)`.
`os.ErrNotExist` is the only "no revocations yet" case (and even that is
unexpected because `Init` writes the CRL). `Revoke` propagates the error before
appending/rewriting; `Status`/`Statuses` propagate it rather than reporting a
revoked cert as `signed`. The existing test that asserts a corrupt CRL yields
`signed` is updated to assert a surfaced error.

### 3. Handshake-time revocation

Add a `VerifyPeerCertificate` (or `VerifyConnection`) callback to the server's
`tls.Config` and to `Identity.ClientTLSConfig`/`ServerTLSConfig`. The callback
rejects the handshake when the presented leaf's serial is on the current CRL.
The server reads its cadir CRL (cached, invalidated on `Revoke`); the agent uses
its stored `crl.pem` when present (best-effort today), so consumers that never
fetch a CRL keep working unchanged. This is additive: absent a CRL, behavior is
today's.

### 4. One atomic-write helper

Introduce `writeFileAtomic(path, data, perm)`: `os.CreateTemp` in the same
directory, `chmod` to `perm` (0600 temp for private keys so no world-readable
window exists), write, `f.Sync()`, `close`, `os.Rename` onto the target, and
fsync the directory. Use it for `serial`, `ca_crl.pem`, `signed/<name>.pem`,
`server_crt.pem`/`server_key.pem`, and the agent ssldir writes. Fold in the
`Init` fix by writing `ca_crt.pem` (the sentinel) last, or by building the cadir
in a temp dir and renaming it into place.

### 5. Bounded, observable policy execution

Set `cmd.WaitDelay` on the policy command so `cmd.Run` cannot block past the
deadline when a descendant retains the stdout/stderr pipe fds; treat
`exec.ErrWaitDelay` as a policy error (fail-closed). Thread `ca.Options.Logger`
into `castore.Options` and log policy denials at Info/Warn and policy errors at
Error, including certname, outcome, and the already-captured bounded stderr.

### 6. Server hardening details

Set `ReadTimeout`/`WriteTimeout`/`IdleTimeout` alongside the existing
`ReadHeaderTimeout`. Non-sentinel handler errors return a generic 500 and are
logged server-side (no `err.Error()` to the client). Reject certname `ca` and
bound `ValidCertname` length so `<name>.pem` fits `NAME_MAX`. On the reuse path,
`VerifyHostname` the cached server leaf against every requested name and re-mint
on mismatch. Check the `Revoke` error (ignoring only `ErrNotFound`) before
`Clean` in both the HTTP and offline paths.

### 7. pki correctness

Persist a monotonic CRL number (a `crl_number` file, or last-parsed CRL number
+ 1) instead of `now.Unix()`. Replace the hardcoded one-hour backdate with a
bounded, configurable skew (default a small value, e.g. 5 minutes) on `SignOpts`
and `CreateCA`.

### 8. CLI/server UX

Lowercase the CLI default certname (match the agent library). Reject unknown
`os.Args[1]` subcommands and leftover `fs.Args()`. Make `durationOr`/`atoiOr`
error on non-empty unparsable input and reject unknown `--flags`. Correct the
`action+"d"` verbs. Special-case `flag.ErrHelp` to exit 0. Send the admin JSON
body with `Content-Type: application/json`. Print `mtls` diagnostics to stderr.

## Risks / Trade-offs

- **Handshake CRL checks add per-connection work.** Mitigate by caching the
  parsed CRL and invalidating on `Revoke`; the check is a serial-set lookup.
- **Failing loud on a corrupt CRL can make `Revoke` error where it used to
  "succeed".** That is the intended behavior — a corrupt CRL is an operator
  problem to surface, not to silently paper over.
- **Backdate change is a behavior change** for anyone relying on the one-hour
  window; the default skew is configurable, so operators can restore it.
- **`WriteTimeout` (30s) bounds handler processing**, including an in-request
  autosign-policy evaluation. The default policy timeout (5s) is well under it;
  an operator configuring `-autosign-policy-timeout` above ~30s must raise the
  server timeouts to match. (The Go agent's own 30s client timeout already bounds
  the exchange regardless.)
- **Handshake revocation now honors an offline `revoke` from another process**:
  `IsRevoked` reloads its cached serial set when `ca_crl.pem` changes on disk
  (modtime+size), so a revoked cert loses access without a server restart. The
  cadir remains a documented single-writer store; this only makes the read side
  self-correcting.
- **Accepted residual (low):** `PUT /certificate_status/:name` still returns a
  business-conflict error string (409) to the authenticated admin caller rather
  than a generic 500; unauthenticated routes are sanitized.

## Migration

No data migration. On-disk files are unchanged; a `crl_number` file is created
lazily. Existing cadirs/ssldirs are read as-is. The only visible behavior
changes are `-h` exit code (1 to 0) and stricter CLI argument rejection.
