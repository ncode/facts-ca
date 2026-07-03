## 1. Trust & Revocation (security-critical)

- [x] 1.1 Bind pinned trust to the verified certificate in `agent.obtainCA`: after the pin/fingerprint check, set `caPEM = pki.EncodeCert(crt)` (re-encode the single verified cert) instead of `caPEM = body`, on both the `CACert` and `CAFingerprint`/`TrustOnFirstUse` paths. (finding 1)
- [x] 1.2 Test: a fetched `/certificate/ca` body of `[pinned CA, extra CA]` whose first block matches the pin is accepted, but the extra CA is NOT in the resulting trust pool / persisted `certs/ca.pem`; a cert signed only by the extra CA is rejected by `validateIssuedCert` and by the identity's pools.
- [x] 1.3 Change `castore.readRevokedLocked` to `([]pki.RevokedEntry, error)`; treat only `os.ErrNotExist` as "no revocations yet" and propagate read/decode/parse errors through `Revoke`, `statusLocked`, `statusWithRevokedLocked`, and `Statuses`. (finding 2)
- [x] 1.4 Test: with a corrupt/truncated `ca_crl.pem`, `Revoke` returns an error and does NOT rewrite the CRL; `Status`/`Statuses` surface the error instead of reporting a revoked cert as `signed`. Update the existing `castore_test.go` case that asserts `signed` on a corrupt CRL.
- [x] 1.5 Enforce revocation at the server handshake: add a `VerifyPeerCertificate`/`VerifyConnection` callback to `ServerTLSConfig` that rejects a presented client leaf whose serial is on the current CRL; cache the parsed CRL and invalidate on `Revoke`. (finding 3)
- [x] 1.6 Enforce revocation in the agent transport: add the same serial-on-CRL rejection to `Identity.ClientTLSConfig` and `ServerTLSConfig`, using the identity's stored CRL when present (no CRL => today's behavior). (missed issue: identity mTLS ignores revocation)
- [x] 1.7 Test: a revoked client cert is rejected by a listener built from `ServerTLSConfig()` (server and identity); a non-revoked cert still succeeds; absence of a CRL preserves current behavior.

## 2. Durable Writes (crash safety)

- [x] 2.1 Add `writeFileAtomic(path, data, perm)` (temp in same dir → chmod → write → `f.Sync()` → close → `os.Rename` → dir fsync; 0600 temp for keys). (findings 9, missed issue: corrupt signed cert)
- [x] 2.2 Use it in `castore` for `serial`, `ca_crl.pem`, `signed/<name>.pem`, `server_crt.pem`, `server_key.pem`; and in `ssldir` for private/public key, cert, CA cert, CRL, CSR.
- [x] 2.3 Write `Init`'s `ca_crt.pem` sentinel last (or build the cadir in a temp dir and rename it into place) so a crash mid-`Init` cannot wedge the dir. (finding 15)
- [x] 2.4 In `ssldir.LoadOrCreateKey`, only regenerate the key when `errors.Is(err, os.ErrNotExist)`; return any other read error. (finding 13)
- [x] 2.5 Test: simulate a partial/failed write of `serial`, `ca_crl.pem`, `signed/<name>.pem`, and the agent key (e.g. inject a temp-write error) and assert the original file is intact and operations fail loudly rather than corrupting state.

## 3. Autosign Policy (bounded & observable)

- [x] 3.1 Set `cmd.WaitDelay` in `runAutosignPolicy` so `cmd.Run` cannot outlive the timeout when a descendant retains the pipe fds; map `exec.ErrWaitDelay` to a policy error (fail-closed). (finding 4)
- [x] 3.2 Thread `ca.Options.Logger` into `castore.Options`; log policy denials (Info/Warn) and policy errors (Error) with certname, outcome, and the captured bounded stderr, per ADR 0010. (finding 5)
- [x] 3.3 Test: a policy that backgrounds a long-lived child returns within ~the timeout (no goroutine/fd leak); a denied and an errored policy each emit the expected log record with stderr.

## 4. Server Hardening

- [x] 4.1 Set `ReadTimeout`/`WriteTimeout`/`IdleTimeout` on the `http.Server` in `ListenAndServe`. (finding 7)
- [x] 4.2 Return a generic 500 (log detail server-side) for non-sentinel handler errors in `getCert`/`getCSR`/`getCRL`/`getStatus`/`delCSR`/`getStatuses`; keep specific 400/404. (finding 12)
- [x] 4.3 Check the `Revoke` error (ignore only `ErrNotFound`) before `Clean` in `delStatus` and in the offline `clean` action. (finding 6)
- [x] 4.4 Reject reserved certname `ca` in submit/sign/clean/revoke and in the agent enroller/`Load`. (finding 17)
- [x] 4.5 Lower `ValidCertname`'s length bound so `<name>.pem` fits a 255-byte filename component (<=251); update the test asserting 255 is valid. (finding 16)
- [x] 4.6 In `ServerTLSCert`, `VerifyHostname` the cached leaf against every requested name and re-mint on mismatch. (finding 14)
- [x] 4.7 Tests for timeouts (or documented rationale), sanitized 500s, revoke-error surfacing, reserved/oversized certname rejection, and stale-leaf re-mint.

## 5. pki Correctness

- [x] 5.1 Persist a monotonic CRL number (a `crl_number` file, or last-parsed number + 1) and pass it to the `RevocationList` template instead of `now.Unix()`. (finding 18)
- [x] 5.2 Replace the fixed one-hour backdate in `SignCSR`/`CreateCA` with a bounded, configurable skew (`SignOpts`/`CreateCA` param) defaulting to a small value (e.g. 5m). (finding 19)
- [x] 5.3 Test: successive CRLs have strictly increasing numbers; issued cert `NotBefore` reflects the configured skew.

## 6. CLI / Server UX & Interop

- [x] 6.1 Lowercase the CLI `defaultCertname` (`strings.ToLower`), matching the agent library. (finding 10)
- [x] 6.2 Reject unknown `os.Args[1]` subcommands and leftover `fs.Args()` in `facts-ca-server` instead of falling through to `serveMain`. (finding 11)
- [x] 6.3 Make `durationOr`/`atoiOr` error on non-empty unparsable input (propagated by the caller); reject unknown `--flags` in the CLI parser. (finding 21)
- [x] 6.4 Send the admin `DesiredState` body with `Content-Type: application/json`. (finding 8)
- [x] 6.5 Fix the offline success verbs (`signd`/`cleand` → `signed`/`cleaned`). (finding 22)
- [x] 6.6 Special-case `flag.ErrHelp` to exit 0 without an ERROR line; avoid double-printing parse errors. (finding 23)
- [x] 6.7 Print `mtls` diagnostics to stderr, leaving stdout for the response body. (finding 24)
- [x] 6.8 Make `IsNotExist` precise (dedicated `ErrNoCA` sentinel when `ca_crt.pem` is absent) so a config error is not misreported as "no CA". (finding 20)
- [x] 6.9 Correct the misleading `admin` comment to describe the actual "any CA-signed cert" behavior. (finding 25)

## 7. Verification

- [x] 7.1 `go test -race ./...` passes.
- [x] 7.2 `go vet ./...` clean; `govulncheck ./...` clean.
- [x] 7.3 `./e2e.sh` passes (native bootstrap + mTLS + revocation path).
- [x] 7.4 `./interop.sh` passes against a real puppetserver (wire compatibility, including the `application/json` admin body).
