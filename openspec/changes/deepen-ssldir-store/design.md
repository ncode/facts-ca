## Context

`internal/ssldir` (97 lines) owns the ssldir layout, all writes, key lifecycle,
and one read (`ReadCACert`), but three reads happen outside it as raw
`os.ReadFile(e.ssl.XxxPath())` in `agent/agent.go` (`:207` cert, `:214` key,
`:421` CRL), and the CLI re-implements layout knowledge in `discoverCertname`
(`cmd/facts-ca-cli/main.go:124-141`). The adversarial review established the
corrected baseline:

- Layout literals in non-test Go code exist **only** in `ssldir.go` and
  `main.go:125,132` — `agent.go` has none.
- The layout itself is frozen contract: `e2e.sh:134-136` asserts
  `certs/<name>.pem`, `certs/ca.pem`, `private_keys/<name>.pem`;
  `interop.sh:38,53-62` reads those paths with openssl (including a 139-char
  certname filename); `README.md:105-107` documents them. None of these are
  consolidation targets.
- `ssldir` has two non-test consumers: `agent` (`agent.go:106,513`) and the CLI
  (`main.go:203`, the frozen `stored at` output line).

Constraints: ADR 0008 (CLI + wire frozen, scripts pass unchanged), ADR 0006
("dir or no dir", no `Store` interface), ADR 0002 (no interface machinery),
ADR 0003 (`ssldir` stays internal), and the hardening change's durability and
permission invariants (agent-enrollment spec `:155-171`).

## Goals / Non-Goals

**Goals:**

- Every ssldir file read and write goes through `internal/ssldir` — locality:
  layout + I/O + atomicity live in one module.
- Certname discovery becomes a store capability with the CLI's exact semantics.
- Read error semantics are explicit and test-pinned instead of ad hoc.

**Non-Goals:**

- No `Store` interface, no pluggable persistence (ADR 0002/0006); the
  `ssl == nil` ephemeral guards in `agent` stay as they are.
- No public API additions to `agent`/`ca`/`pki`.
- No change to the on-disk layout, permissions, or atomicity mechanics.
- Not touching the CA-side store (`internal/castore`) — its `cadir` is a
  different layout.

## Decisions

### 1. Reads mirror writes: `ReadCert`, `ReadPrivateKey`, `ReadCRL` return raw PEM bytes

The store already exposes `ReadCACert() ([]byte, error)`; the three new readers
follow the same shape (`[]byte, error`, no parsing). Parsing/validation stays in
`agent` (`pki.DecodeCert`, `validateIssuedCert`) — the store owns mechanics, the
enroller owns policy.

*Alternative considered*: returning parsed types (`*x509.Certificate`,
`crypto.Signer`). Rejected — it would pull `pki` into `ssldir`, invert the
dependency direction for no caller benefit, and diverge from the existing
`ReadCACert` shape.

### 2. Error contract: raw OS errors from the store, wrapping stays in `agent`

Store reads return the underlying error unmodified (as `ReadCACert` does
today), so:

- `errors.Is(err, os.ErrNotExist)` keeps working for the not-provisioned fast
  paths (`agent.go:192,208,215,261`).
- `agent.loadFromDisk` keeps its existing `fmt.Errorf` wrapping, so
  user-visible error text is byte-identical.
- `storedCRL` (`agent.go:414-423`) keeps its deliberate leniency: any read
  error → no CRL, non-fatal.

*Alternative considered*: a typed `ErrNotProvisioned` sentinel in `ssldir`.
Rejected — new surface duplicating what `os.ErrNotExist` already expresses;
fails the deletion test.

### 3. Path accessors stay exported; the CLI keeps `CertPath()`

`cmd/facts-ca-cli/main.go:203` prints the frozen
`certificate %s; stored at %s` line from `ssldir.New(c.dir, name).CertPath()`.
`internal/` already makes these symbols invisible outside the module, which is
the encapsulation ADR 0003 asks for. Unexporting them would force the CLI to
re-derive the path (re-introducing layout knowledge — the opposite of the
goal) or force a public facade addition for one print statement.

*Alternative considered*: an `Identity.CertPath()`-style accessor on the agent
facade. Rejected — public API for a single in-module caller.

### 4. `DiscoverCertname` moves into the store, semantics bit-for-bit

New method `ssldir.DiscoverCertname(dir string) string` (package-level, since
discovery runs before a certname is known) with exactly the CLI's rules: read
`<dir>/certs`, skip directories, skip `ca.pem`, require `.pem` suffix, exactly
one candidate → its base name, zero or several → `""` (caller falls back to
FQDN). These semantics are behaviorally pinned by `e2e.sh:139,143`, which run
`ca list` and `mtls` without `--certname`. The CLI function becomes a delegate;
its tests (`main_test.go:41-70`) and bench move to `ssldir` (a thin CLI-level
test remains to pin the delegation).

### 5. Hardening invariants are carried, not re-derived

All writes keep going through `internal/atomicfile`; `private_keys` stays 0700
(chmod'd even when pre-existing); keys 0600, public material 0644;
`LoadOrCreateKey` regenerates only on `os.ErrNotExist`. The new readers are
read-only and touch none of this, but the ssldir test suite gains assertions
that pin the invariants at the store level so a future edit can't drop them
silently.

## Risks / Trade-offs

- [Error text drift breaks user-facing output] → wrapping stays in `agent`
  (Decision 2); `e2e.sh` gates the frozen strings.
- [CRL leniency accidentally made strict, failing enrollment on a corrupt
  `crl.pem`] → explicit spec scenario + unit test asserting non-fatal behavior.
- [Discovery semantics drift (e.g. accepting `ca.pem` or ambiguous matches)]
  → tests move with the function and assert the zero/one/many cases;
  `e2e.sh:139,143` gate the end-to-end flow.
- [Store gains a dependency cycle] → `ssldir` continues to import only
  `internal/atomicfile` + stdlib; enforced by review (it must not import
  `agent`, `ca`, or `pki`).

## Migration Plan

Pure in-module refactor, single PR. No on-disk, wire, or CLI change; rollback
is `git revert`. Acceptance: `./e2e.sh` and `./interop.sh` pass with the
scripts byte-unchanged, plus the standard CI gates.

## Open Questions

None — the review resolved the two that existed (path accessors stay exported;
discovery lives in `ssldir`).
