## 1. Freeze Store Lifecycle Semantics

- [x] 1.1 Add `internal/castore` tests for signed, pending-only with a missing or corrupt CRL, already-revoked without a CRL rewrite, missing, and repeated clean cases.
- [x] 1.2 Add signed-certificate failure tests for a missing CRL, corrupt CRL, CRL write failure, and deletion failure after successful revocation; assert `revoke:` context and no artifact removal for each revocation failure, inject deletion failure portably with a non-empty `requests/<name>.pem` directory, then remove the obstruction and prove retry succeeds without another CRL entry or rewrite.
- [x] 1.3 Extend the policy helper-process harness to exercise both serialized outcomes: when clean wins, assert `SubmitCSR` reports unsigned, the CSR/certificate are absent, and the CRL is byte-for-byte unchanged; when signing wins, capture the issued serial and assert clean records it once before removing the artifacts, explicitly rejecting any signed-and-deleted outcome whose serial is absent from the CRL.

## 2. Implement the Canonical Store Operation

- [x] 2.1 Factor the existing revocation body into a private lock-assuming helper while preserving public `Revoke` validation, locking, idempotence, and error behavior.
- [x] 2.2 Change store `Clean` to hold the existing mutex across revoke-if-signed and deletion, skip CRL access for pending-only cleanup, wrap real revocation errors with `revoke:` context, and remove the signed certificate last.
- [x] 2.3 Update `ca.Clean` tests and API documentation to establish the canonical direct-call behavior without adding a deletion-only API or new abstraction.

## 3. Collapse Adapter Orchestration

- [x] 3.1 Replace the HTTP handler's separate revoke and clean calls with one public `CA.Clean` call, and add handler/client tests for 204 with an empty body, exact 404 and 500 bodies, client acceptance of 200/204, and exact `server returned 404`/`server returned 500` errors.
- [x] 3.2 Replace the offline server CLI's separate revoke and clean calls with one public `CA.Clean` call, and add process-level tests for exact success stdout/exit 0 plus not-found and `revoke: <cause>` stderr substrings, no success line, and exit 1.

## 4. Validate the Change

- [x] 4.1 Run `gofmt` and focused `go test -race` checks for `./internal/castore`, `./ca`, and `./cmd/facts-ca-server`, including the deterministically coordinated policy cases.
- [x] 4.2 Run the repository-wide formatting, vet, build, test, and race gates (`make all` and `make race`), run `make e2e` and `make interop` when its Docker prerequisite is available, and run `openspec validate deepen-ca-clean-lifecycle --type change --strict --no-interactive`.
- [x] 4.3 Raise the module and documented minimum to Go 1.26.5, then prove the security follow-up with local and nlab `govulncheck`, the full package tests, and the 18-target release build.
