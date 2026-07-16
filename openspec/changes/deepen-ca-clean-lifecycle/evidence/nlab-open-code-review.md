# nlab and Open Code Review validation

Initial matrix: 2026-07-11  
Go 1.26.5 follow-up: 2026-07-16

## Result

The `deepen-ca-clean-lifecycle` implementation passes all change-specific,
cross-build, and supported native-runtime checks. Open Code Review found no
actionable issue in the production change.

The release-level issue found during the initial matrix is resolved in the
same candidate: the module now requires Go 1.26.5 and `govulncheck` reports no
vulnerabilities locally or on nlab.

## nlab host

- Exact working tree synced to `/tmp/facts-ca-clean-lifecycle`; local `.git`,
  `.claude`, `.codex`, and generated binaries were excluded.
- `/usr/local/go/bin/go test -count=1 ./...`: pass across all 11 packages.
- `/usr/local/go/bin/go vet ./...`: pass.
- `make VERSION=nlab build`: pass.
- `make e2e`: pass.
- `TestCleanSerializesWithAutosignPolicy`, 20 consecutive executions: pass.
- Non-root `TestRevokeFailsLoudLeavesCRLIntact` and
  `TestCleanCRLWriteFailurePreservesArtifacts`: pass.
- `govulncheck ./...`: GO-2026-5856 found in the Go 1.26.4 standard library,
  with reachable `crypto/tls` traces; fixed in Go 1.26.5.

nlab's base host has no C compiler, so `go test -race` cannot link there. It
also has no Docker or Podman, so Puppetserver interop cannot run there. The
same working tree passed `make race` and `make interop` on the local macOS
host before this matrix.

## Go 1.26.5 security follow-up

- `go.mod` and `CONTRIBUTING.md` now require Go 1.26.5. GitHub Actions reads
  the exact version from `go.mod`; the integration images already follow the
  latest Go 1.26 patch release.
- The [Go vulnerability report](https://pkg.go.dev/vuln/GO-2026-5856) marks
  Go versions before 1.26.5 as affected, and the
  [Go release history](https://go.dev/doc/devel/release) records the 1.26.5
  `crypto/tls` security fix.
- Local Go 1.26.5 passed `go mod tidy`, `go tool govulncheck ./...`, `make all`,
  `make race`, `make e2e`, real-puppetserver `make interop`, and the full
  18-target `make dist` matrix.
- On nlab, the module requirement selected Go 1.26.5 without replacing the
  host's system Go. The exact workspace passed `go test -count=1 ./...`,
  `go vet ./...`, and `go tool govulncheck ./...`; the vulnerability scan
  reported no findings.

## Release matrix

Both commands and the three affected test packages (`ca`, `internal/castore`,
and `cmd/facts-ca-server`) cross-compiled successfully for every configured
target:

- linux: amd64, arm64
- darwin: amd64, arm64
- windows: amd64, arm64
- freebsd: amd64, arm, arm64
- openbsd: amd64, arm, arm64
- netbsd: amd64, arm, arm64
- dragonfly: amd64
- illumos: amd64
- plan9: amd64

The full `make dist` archive and checksum gate also passed for all 18 targets.
Because nlab lacks the `zip` command, the gate used a temporary
`python3 -m zipfile` shim; no host package was installed.

## Native guests

Full test binaries for all three affected packages plus command `--version`
smokes passed on:

- FreeBSD, OmniOS/illumos, OpenBSD, NetBSD, DragonFly BSD, and Windows
- Ubuntu 24.04, Debian 12, Fedora 43, openSUSE Tumbleweed, Oracle Linux 9,
  Rocky Linux 9, AlmaLinux 9, Alpine 3.24, Arch Linux, and NixOS

On Plan 9, the complete `internal/castore` and `cmd/facts-ca-server` test
binaries passed, both command smokes passed, and every `Clean` test in `ca`
passed. The full `ca` binary still has the pre-existing unrelated failure:
`TestServerRejectsRevokedClientAtHandshake` cannot listen on
`127.0.0.1:0` because Plan 9 reports it is not a local IP address.

The permission-injection CRL write test intentionally skips Windows, Plan 9,
and root Unix runs; its non-root Debian execution passed.

## Open Code Review

Open Code Review 1.0.0 reviewed the four changed production Go files and the
OpenSpec YAML using the configured `gpt-5.6-sol` endpoint. Its built-in path
filter excludes `_test.go` and Markdown files even when custom rules are
provided; those files were covered by native tests and separate adversarial
reviews.

OCR produced one comment suggesting that `Clean` should continue deleting the
signed certificate after pending-CSR deletion fails. The comment was rejected
as contrary to the accepted requirement and design: the signed certificate is
removed last so any deletion failure leaves a revoked, observable certificate
for safe retry. There were zero actionable OCR findings.
