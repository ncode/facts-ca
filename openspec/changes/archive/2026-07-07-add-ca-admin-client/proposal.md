## Why

`cmd/facts-ca-cli` embeds a remote CA-admin protocol client in the binary:
`cmdCA` (`main.go:305-362`) hand-builds admin URLs from `capi.Base`, marshals
`ca.DesiredState`, unmarshals `[]ca.Status`, and drives list/sign/revoke over
the wire with its own HTTP helpers (`httpGET`/`httpPUT`/`do`,
`main.go:376-405`) and its own `mtlsClient` (`main.go:370-372`). No library
admin client exists, so a CLI feature cannot be expressed on the facades —
exactly the failure ADR 0008 designed the reference binaries to detect ("if a
CLI feature can't be expressed cleanly on the API, the API is wrong").

An adversarial review confirmed every line reference and added three
corrections that shape this proposal:

1. **The embedded client is partial, not complete**: 3 of the 6 mTLS-gated
   admin operations (`ca/handler.go:70-76`) — no single-status GET, no clean
   (`DELETE certificate_status`), no CSR delete.
2. **The "duplication" hides deliberate divergence**: the CLI's `httpPUT`
   sends `application/json` (admin body) while the agent's sends the PEM
   content type (CSR); the CLI silently truncates responses at 4 MiB while the
   agent errors explicitly; `mtlsClient` is strictly *weaker* than
   `Identity.HTTPClient` (bare `http.Transport`: no proxy-from-env, no HTTP/2,
   no default dial timeouts). A naive unification would silently change frozen
   binary behavior.
3. **`ca sign` and `ca revoke` are wire-ungated today**: `e2e.sh` only
   exercises `ca list` (the server runs `-autosign`), and `interop.sh` runs no
   admin command at all — so the admin wire path can regress with all gates
   green. The library client must bring its own through-the-handler coverage.

## What Changes

- **New public `ca.Client`** — a concrete type (ADR 0002: no interfaces) in
  the existing `ca` facade (ADR 0003: no new public package): constructor
  takes the server base URL and a caller-supplied `*http.Client`; methods take
  `context.Context` and cover the full 6-operation admin surface: `Statuses`
  (list), `Status(name)`, `Sign(name)`, `Revoke(name)`, `Clean(name)`,
  `DeleteRequest(name)`. Signatures use the single-homed `ca.Status` /
  `ca.DesiredState` (this change lands **after** `unify-wire-dtos`).
- **Wire bytes preserved exactly**: routes under `capi.Base` with
  `url.PathEscape(name)`; `PUT certificate_status` with
  `Content-Type: application/json` and `{"desired_state":"signed"|"revoked"}`
  (omitempty drops `dns_alt_names`/`cert_ttl`); the frozen `Accept:
  text/plain` quirk on GETs; 200-and-204 accepted for state changes.
- **Bounded responses**: the agent's named-constant 4 MiB cap with an explicit
  oversize error replaces the CLI's silent truncation (the one deliberate,
  documented behavior improvement — silent truncation of a JSON body fails
  later anyway, with a worse error).
- **CLI shrinks to flags + printing**: `cmdCA` calls `ca.Client`; the CLI's
  `httpGET`/`httpPUT`/`do` and `mtlsClient` are deleted. The CLI passes a
  client built with its **current** transport behavior (bare transport,
  pinned `ServerName`, 30s timeout), so binary behavior in proxied/h2
  environments is byte-identical (ADR 0008). Frozen output strings —
  `%-40s %-10s %s` rows, `<name>: signed|revoked`, `server returned %d[: %s]`
  — are preserved byte-for-byte.
- **The ungated wire path gets tests**: client-through-`ca.Handler()` coverage
  for all six operations, including the sign/revoke bodies interop.sh never
  sees.

## Capabilities

### New Capabilities

- `ca-admin-client`: remote administration of a Puppet-compatible CA over the
  CA v1 wire — operation set, wire fidelity, transport neutrality, bounded
  responses, context handling, and the auth model.

### Modified Capabilities

None (server-side `embeddable-ca` behavior is untouched; the frozen CLI
contract is an ADR 0008 gate, not a spec change).

## Impact

- New file(s) in `ca/` (client + tests); `cmd/facts-ca-cli/main.go` loses
  ~100 lines (cmdCA internals, HTTP helpers, mtlsClient) and keeps
  `capi.ValidCertname` in `resolveCommon` as an in-module internal import.
- CLI unit tests (`main_test.go:129-203`) that call `cmdCA`/`httpGET`/`httpPUT`
  directly migrate to the library client's test suite; a thin CLI test pins
  output formatting.
- Consumer services gain remote CA administration with zero Puppet-protocol
  knowledge (leverage: one module, N consumers).
- Auth model documented on the client: admin routes authorize **any**
  CA-signed leaf (`handler.go:164-172`) — the client needs an enrolled
  identity's `*http.Client`, and grants full admin power to any enrolled node.
- Sequencing: depends on `unify-wire-dtos` (client signatures use the
  single-homed DTOs).
- Gates: `./e2e.sh`, `./interop.sh` byte-unchanged; new client wire tests;
  standard CI gates (race, vet, govulncheck, gofmt, cross-compile).
