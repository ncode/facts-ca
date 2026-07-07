## 1. Library client (pure addition, no CLI change)

- [x] 1.1 Add `ca.Client` + `ca.NewClient(server string, hc *http.Client)`: `:8140` default-port handling matching `resolveCommon`, base URL from `capi.Base`, no transport/TLS decisions.
- [x] 1.2 Implement `Statuses(ctx)` and `Status(ctx, name)`: GET with the frozen `Accept: text/plain` header, decode `[]ca.Status`/`ca.Status`, 4 MiB bound with explicit oversize error.
- [x] 1.3 Implement `Sign(ctx, name)` and `Revoke(ctx, name)`: `PUT certificate_status/<url.PathEscape(name)>`, `Content-Type: application/json`, body exactly `{"desired_state":"signed"|"revoked"}`, accept 200 and 204; error text `server returned %d[: %s]` (frozen CLI format).
- [x] 1.4 Implement `Clean(ctx, name)` (`DELETE certificate_status`; doc-comment the server-side revoke-then-clean) and `DeleteRequest(ctx, name)` (`DELETE certificate_request`).
- [x] 1.5 Wire tests through `ca.Handler()` + real store in `t.TempDir()` for all six operations: assert request method/path/escaping, headers, exact PUT bodies, 200/204 handling, oversize error, and context cancellation. (Closes the sign/revoke wire-coverage hole.)
- [x] 1.6 Document the auth model on `Client`: admin routes authorize any CA-signed leaf; callers supply an enrolled identity's `*http.Client`.

## 2. Rewire cmd/facts-ca-cli

- [x] 2.1 Build the CLI's `*http.Client` exactly as today's `mtlsClient` (bare `http.Transport`, pinned `ServerName`, 30s timeout) and pass it to `ca.NewClient`; add a test asserting the transport stays bare (nil Proxy) so proxied/h2 behavior can't drift.
- [x] 2.2 Reimplement `cmdCA` on `ca.Client`, keeping stdout byte-identical: `%-40s %-10s %s` list rows, `<name>: signed|revoked`, `error: <err>` + exit 1, usage + exit 2.
- [x] 2.3 Delete the CLI's `httpGET`/`httpPUT`/`do` and `mtlsClient`; `capi.Base` import leaves the CLI; `capi.ValidCertname` in `resolveCommon` stays (in-module internal import).
- [x] 2.4 Migrate `main_test.go:129-203` protocol assertions to the library suite; keep thin CLI tests pinning output formatting and exit codes.

## 3. Verification

- [x] 3.1 `gofmt -l` clean; `go mod tidy` unchanged; `go vet ./...`; `go tool govulncheck ./...`; `go test ./...` and `go test -race ./...`.
- [x] 3.2 `./e2e.sh` passes byte-unchanged (gates `ca list` end-to-end and the mTLS admin flow).
- [x] 3.3 `./interop.sh` passes byte-unchanged.
- [x] 3.4 Cross-compile check for the CI matrix targets.
- [x] 3.5 Confirm sequencing: `unify-wire-dtos` is applied first (client signatures use the single-homed DTOs).
