## 1. Store reads (internal/ssldir)

- [x] 1.1 Add `ReadCert()`, `ReadPrivateKey()`, `ReadCRL()` to `internal/ssldir` returning raw PEM bytes and the unmodified underlying error (same shape as `ReadCACert`); tests assert content round-trip and that `errors.Is(err, os.ErrNotExist)` holds for absent files.
- [x] 1.2 Add store-level tests pinning the hardening invariants (writes via `atomicfile`, 0700 `private_keys` incl. chmod of pre-existing dirs, 0600 key / 0644 public material, `LoadOrCreateKey` regenerates only on `os.ErrNotExist`) so future edits can't drop them silently.
- [x] 1.3 Verify `internal/ssldir` imports only `internal/atomicfile` + stdlib (no `agent`/`ca`/`pki`).

## 2. Certname discovery (internal/ssldir)

- [x] 2.1 Add `ssldir.DiscoverCertname(dir string) string` with `discoverCertname`'s exact semantics: read `<dir>/certs`, skip directories, skip `ca.pem`, require `.pem`, exactly one candidate → base name, zero or several → `""`.
- [x] 2.2 Move the discovery tests from `cmd/facts-ca-cli/main_test.go:41-70` (and the bench from `main_bench_test.go`) to `internal/ssldir`, covering the zero/one/many and non-`.pem`/directory cases.

## 3. Rewire agent/

- [x] 3.1 Replace the raw reads in `agent.loadFromDisk` (`agent.go:207,214`) with `e.ssl.ReadCert()`/`e.ssl.ReadPrivateKey()`, keeping the existing `fmt.Errorf` wrapping in `agent` byte-identical.
- [x] 3.2 Replace the raw CRL read in `storedCRL` (`agent.go:421`) with `e.ssl.ReadCRL()`, preserving the lenient any-error→no-CRL behavior; add a unit test asserting a corrupt `crl.pem` is non-fatal.
- [x] 3.3 Confirm no `os.ReadFile`/`os.WriteFile` against ssldir paths remains in `agent/` (grep); the `ssl == nil` ephemeral guards and `TestEnrollEphemeralWritesNothing` are untouched.

## 4. Rewire cmd/facts-ca-cli

- [x] 4.1 Make `discoverCertname` a delegate to `ssldir.DiscoverCertname`; keep a thin CLI test pinning the delegation and FQDN fallback in `resolveCommon`.
- [x] 4.2 Leave `main.go:203` (`stored at` line via `CertPath()`) untouched; assert the printed path in the existing CLI test.

## 5. Verification

- [x] 5.1 `gofmt -l` clean; `go mod tidy` leaves go.mod/go.sum unchanged; `go vet ./...`; `go tool govulncheck ./...`.
- [x] 5.2 `go test ./...` and `go test -race ./...` pass.
- [x] 5.3 `./e2e.sh` passes byte-unchanged (gates the ssldir layout at `:134-136` and the no-`--certname` flows at `:139,143`).
- [x] 5.4 `./interop.sh` passes byte-unchanged (gates the layout via openssl reads incl. the 139-char certname).
- [x] 5.5 Cross-compile check: `go build ./...` for the CI matrix targets (incl. plan9, windows).
