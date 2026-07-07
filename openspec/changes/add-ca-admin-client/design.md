## Context

The remote CA-admin protocol lives only inside `cmd/facts-ca-cli` (`cmdCA`,
`main.go:305-362`, plus its own HTTP stack at `:370-405`). The library offers
no way to administer a *remote* CA: `ca.Sign`/`Revoke`/`Clean`/`Statuses` are
local (they operate on the cadir behind the embedded CA), and `agent` only
enrolls. The adversarial review verified the friction and established the
constraints this design must satisfy:

- **Placement**: ADR 0003 allows only the `agent`, `ca`, `pki` facades as
  public surface — a new public package needs a new ADR; ADR 0002 forbids
  interface machinery.
- **Frozen binary behavior**: all cmdCA stdout/stderr strings and exit codes
  are contract under ADR 0008's blanket freeze — including behavior no script
  gates (proxy handling, HTTP version, sign/revoke wire bodies).
- **Deliberate divergences the "duplication" hides**: admin PUTs are
  `application/json` (vs the agent's PEM CSR PUT); GETs send the frozen
  `Accept: text/plain` quirk even for JSON endpoints; the CLI truncates
  responses silently at 4 MiB (agent errors explicitly); `mtlsClient` is a
  bare `http.Transport` (no proxy-from-env, no HTTP/2, no default dial
  timeouts) — strictly weaker than `Identity.HTTPClient`'s
  `http.DefaultTransport` clone.
- **Coverage hole**: `ca sign`/`ca revoke` wire behavior is exercised by no
  gate (e2e.sh runs `-autosign` and only asserts `ca list`; interop.sh runs no
  admin command).

## Goals / Non-Goals

**Goals:**

- A deep remote-admin module: one public type, the whole protocol behind it —
  URL shapes, DTO encoding, content types, status-code mapping, response
  bounds.
- CLI becomes a thin adapter again (flags + printing), byte-identical output.
- Close the sign/revoke wire-coverage hole with client-through-handler tests.

**Non-Goals:**

- No pluggable protocol/backends (ADR 0002); `Client` is concrete.
- No new public package and no changes to `agent`'s surface.
- No auth/allowlist changes — the "any CA-signed cert is admin" model is a
  documented known simplification and stays.
- No retry/backoff logic; callers own resilience policy.

## Decisions

### 1. The client lives in `ca` as `ca.Client`

The CA half owns both ends of its admin protocol: the handler serves
`certificate_status`, the client drives it. This adds no import edge between
facades (`ca` already imports `capi` for `Base`/content types), keeps
`agent`/`ca` decoupled, and honors ADR 0003.

*Alternatives considered*:

- Methods on `agent.Identity` — wrong owner (enrollment identity ≠ CA
  administration), couples the agent half to CA-admin DTOs, and forces
  `agent` → `ca` imports.
- A third public package (`caadmin`) — cleanest naming but invalid under
  ADR 0003 without a new ADR; not worth reopening for one type.

### 2. Constructor takes a caller-supplied `*http.Client` — transport neutrality

`ca.NewClient(server string, hc *http.Client) *Client`. The client makes **no**
TLS or transport decisions; whoever owns the identity owns the transport:

- The CLI passes a client built exactly like today's `mtlsClient` (bare
  `http.Transport`, pinned `ServerName`, 30s total timeout) → binary behavior
  is byte-identical, including in proxied/HTTP2 environments no gate observes.
- Library consumers pass `identity.HTTPClient()` (proxy-aware, HTTP/2) — the
  richer transport is *their* choice, not a silent change.

This dissolves the mtlsClient-vs-HTTPClient behavior question instead of
answering it globally. The `server` argument gets the same `:8140` defaulting
the CLI applies today (`net.SplitHostPort` fallback), so the CLI's
`resolveCommon` keeps producing identical URLs.

### 3. Full 6-operation surface, wire bytes pinned

`Statuses(ctx)`, `Status(ctx, name)`, `Sign(ctx, name)`, `Revoke(ctx, name)`,
`Clean(ctx, name)`, `DeleteRequest(ctx, name)` — covering all mTLS-gated admin
routes (`handler.go:70-76`), not just the CLI's current 3. Wire checklist the
implementation and tests pin:

- Routes under `capi.Base` with `url.PathEscape(name)`.
- `PUT certificate_status/<name>` body `{"desired_state":"signed"|"revoked"}`,
  `Content-Type: application/json`; `omitempty` drops
  `dns_alt_names`/`cert_ttl`.
- GETs send `Accept: text/plain` (`capi.PEMContentType`) even for JSON
  endpoints — a frozen wire quirk a "clean" client would be tempted to fix;
  it stays.
- `Sign`/`Revoke` accept 200 **and** 204 (`main.go:353-354` behavior).
- Error text preserves the CLI's frozen format: failures surface as
  `server returned %d` / `server returned %d: %s` so `cmdCA`'s
  `error: <err>` stderr lines are byte-identical.
- `DesiredState.DNSAltNames`/`CertTTL` are **not** exposed as parameters —
  CLI parity today; adding them later is additive.

### 4. Responses are bounded with an explicit oversize error

The client adopts the agent's approach (named 4 MiB constant + explicit error)
over the CLI's silent `io.LimitReader` truncation. This is the one deliberate
behavior delta: a truncated JSON body already fails, just with a worse error
downstream; no gated flow can observe the difference below the cap. Recorded
here as an accepted deviation rather than smuggled in as "equivalent".

### 5. The client brings the missing wire coverage

Client-through-`ca.Handler()` tests (in-process, `httptest` + real handler +
real store in `t.TempDir()`) exercise all six operations — including the
sign/revoke request bodies and status codes that today no script gates. These
tests double as the executable wire spec for the `ca-admin-client` capability.

## Risks / Trade-offs

- [A "client" type in the server-half package reads oddly] → accepted: the
  package is the *CA half*, not "the server"; the protocol's two ends belong
  to one owner. Naming (`ca.Client`) and doc comment make the role explicit.
- [CLI output drift while rewiring cmdCA] → thin CLI tests pin
  `%-40s %-10s %s`, `<name>: signed|revoked`, `error: ...` + exit codes
  byte-for-byte; e2e.sh gates `ca list` end-to-end.
- [Silent transport change in the binary] → Decision 2 keeps the CLI's exact
  transport; a CLI test asserts the constructed client's transport is bare
  (no proxy func) to prevent regression.
- [Public surface growth (ADR 0003 counts every symbol)] → one type, one
  constructor, six methods; no options struct, no interfaces; sized as the
  minimum that expresses the CLI plus the three missing operations.
- [DTO coupling] → sequenced after `unify-wire-dtos`; signatures use
  `ca.Status` (alias) and `ca.DesiredState` — no internal type leaks.

## Migration Plan

Single PR after `unify-wire-dtos` lands. Step 1: add `ca.Client` + wire tests
(no CLI change — pure addition). Step 2: rewire `cmdCA` onto it and delete the
CLI's HTTP stack; migrate `main_test.go:129-203` to the library suite, keep
thin CLI formatting tests. Rollback: revert step 2 independently of step 1.
Acceptance: `./e2e.sh` and `./interop.sh` byte-unchanged, new wire tests green,
standard CI gates.

## Open Questions

- Naming of the `DELETE certificate_status` operation: on the wire it is one
  route, but the server implements it as revoke-then-clean
  (`handler.go:244-251`). Current lean: call it `Clean` and document that the
  server also revokes a signed certificate first. Decide at apply time with a
  one-line note in the client doc.
