## Why

The agent ssldir store is write-complete but read-incomplete: `internal/ssldir`
owns all writes (`WriteCert`/`WriteCACert`/`WriteCRL`/`WriteCSR`), key lifecycle
(`LoadOrCreateKey`, `HasCert`/`HasKey`) and one read (`ReadCACert`), but the
enrollment flow performs raw `os.ReadFile` against store paths from outside the
store — `agent/agent.go:207` (cert), `:214` (private key), `:421` (CRL) — each
with its own ad-hoc error wrapping. Separately, `cmd/facts-ca-cli`'s
`discoverCertname` (`main.go:124-141`) re-implements the ssldir layout
(`<dir>/certs`, skip `ca.pem`, trim `.pem`) — the only place outside
`internal/ssldir` where layout literals appear in non-test Go code.

An adversarial review corrected the original motivation: `agent/agent.go`
contains **zero** layout knowledge (all its reads take paths from ssldir
accessors), and the layout mentions in `e2e.sh`, `interop.sh`, and `README.md`
are frozen-contract assertions of the Puppet-compatible layout (ADR 0008), not
removable duplication. The real friction is (a) read I/O and its error
semantics scattered outside the store, and (b) `discoverCertname` duplicating
layout knowledge in the CLI.

## What Changes

- `internal/ssldir` gains the missing reads — `ReadCert`, `ReadPrivateKey`,
  `ReadCRL` — so every ssldir file I/O goes through the store; `agent/` stops
  calling `os.ReadFile` on store paths.
- `internal/ssldir` gains certname discovery with `discoverCertname`'s exact
  semantics (skip directories, skip `ca.pem`, require `.pem` suffix, exactly
  one match → that name, zero or ambiguous → empty); the CLI delegates to it.
- Path accessors (`CertPath` etc.) **stay exported**: `cmd/facts-ca-cli` is a
  legitimate in-module consumer (`main.go:203` prints the frozen
  `certificate %s; stored at %s` line), and `internal/` already hides them from
  external modules per ADR 0003. (The earlier "path joiners go internal" idea
  was refuted by the review.)
- The read error contract is pinned: "not found" stays detectable via
  `errors.Is(err, os.ErrNotExist)` (the not-provisioned fast paths at
  `agent.go:192,208,215,261` depend on it), corrupt-store reads stay loud, and
  CRL reads stay lenient (missing/unreadable `crl.pem` remains non-fatal,
  `agent.go:414-423`).
- No behavior change: on-disk layout, CLI flags/output, and wire behavior are
  byte-identical; `./e2e.sh` and `./interop.sh` pass unchanged.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `agent-enrollment`: the "Agent store preserves an existing key and writes
  durably" requirement broadens to make the store the sole reader and writer
  of ssldir files, with the read error semantics (not-found detectable,
  corrupt loud, CRL lenient) stated as requirements; a new "stored certname
  discovery" requirement captures the discovery semantics the CLI's
  no-`--certname` flow depends on (exercised by `e2e.sh:139,143`).

## Impact

- `internal/ssldir/ssldir.go` (+3 read methods, +discovery, tests move in from
  `cmd/facts-ca-cli/main_test.go:41-70` and benches).
- `agent/agent.go` `loadFromDisk`/`storedCRL` switch to store reads; error
  wrapping stays in `agent` so user-visible error text is unchanged.
- `cmd/facts-ca-cli/main.go` `discoverCertname` becomes a one-line delegate;
  `main.go:203` keeps using `ssldir.New(...).CertPath()`.
- No public API change; `internal/ssldir` stays internal and gains no imports
  of `agent`/`ca`/`pki`.
- Hardening invariants carry over verbatim: `atomicfile` for all writes, 0700
  `private_keys` (chmod'd even when pre-existing), 0600 keys / 0644 public
  material, `LoadOrCreateKey` regenerates only on `os.ErrNotExist`
  (agent-enrollment spec `:157`).
- The ephemeral path (`Dir == ""`) is untouched: the `ssl == nil` guards in
  `agent` remain, no `Store` interface is introduced (ADR 0002/0006).
- Gates: `./e2e.sh`, `./interop.sh` byte-unchanged; `go test -race ./...`,
  `go vet`, `govulncheck`, gofmt, cross-compile matrix all clean.
