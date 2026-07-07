## 1. Golden-JSON drift guard (lands first, against current code)

- [x] 1.1 Add a golden literal-key JSON test driving `GET certificate_statuses` through `ca.Handler()`, asserting the response against fixed JSON text with all 10 keys; cover `omitempty` both ways (`serial_number`, `authorization_extensions` present and absent).
- [x] 1.2 Add a golden test for the `desired_state` request body keys (`desired_state`, `dns_alt_names`, `cert_ttl`) through the handler's decode path.
- [x] 1.3 Confirm both tests pass at current HEAD (they pin today's wire, not the refactor).

## 2. Single-home Status

- [x] 2.1 Replace the `ca.Status` struct (`ca/handler.go:21-32`) with `type Status = capi.CertStatus`; add the field/JSON-key doc comment (pkgsite mitigation).
- [x] 2.2 Delete `statusFromInternal` (`handler.go:44-57`) and its call sites (`handler.go:183`, `ca.go:144`); `ca.Statuses` (`ca.go:149-158`) returns the store slice directly.
- [x] 2.3 Replace the false comment at `ca/handler.go:42-43` with one naming the golden test as the drift guard.
- [x] 2.4 Verify `cmd/facts-ca-server/main.go:63` and `cmd/facts-ca-cli` compile unchanged and their output is byte-identical (`%-40s %-10s %s` rows).

## 3. Single-home DesiredState

- [x] 3.1 Delete dead `capi.DesiredState` (`internal/capi/capi.go:62-66`); re-verify zero references (`go build ./...` + grep).
- [x] 3.2 Keep `ca.DesiredState` as the sole declaration; confirm the CLI marshal site (`cmd/facts-ca-cli/main.go:348`) is untouched.

## 4. Verification

- [x] 4.1 Golden-JSON tests still green post-refactor (same fixed text — proves wire bytes unchanged by construction).
- [x] 4.2 `gofmt -l` clean; `go mod tidy` unchanged; `go vet ./...`; `go tool govulncheck ./...`; `go test ./...` and `go test -race ./...`.
- [x] 4.3 `./e2e.sh` passes byte-unchanged (incl. `:139` `ca list` grep).
- [x] 4.4 `./interop.sh` passes byte-unchanged.
- [x] 4.5 External-consumer smoke: a tiny throwaway module importing `ca` uses `ca.Status` fields and a composite literal (compile check for the alias's external usability), then is discarded.
