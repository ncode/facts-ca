# embeddable-ca Specification

## Purpose
TBD - created by archiving change toolkit-refactor. Update Purpose after archive.
## Requirements
### Requirement: Create or load a CA

The `ca` package SHALL provide `Init(Options) (*CA, error)` to create a new
Puppet-compatible CA in `Options.Dir` (a durable cadir) and `Open(Options)
(*CA, error)` to load an existing one.

#### Scenario: Init creates a fresh CA

- **WHEN** `Init` runs against an empty directory
- **THEN** it generates the CA key and self-signed certificate and writes the
  cadir layout (ca cert/key, serial, CRL, signed/ and requests/)

#### Scenario: Init refuses to clobber an existing CA

- **WHEN** `Init` runs against a directory that already holds a CA certificate
- **THEN** it returns an error rather than overwriting

### Requirement: Mountable Puppet CA v1 handler

`*CA` SHALL expose `Handler() http.Handler` serving the Puppet CA v1 routes so a
consumer can mount it on its own server alongside other routes. The handler SHALL
preserve the Puppet CA v1 wire behavior.

#### Scenario: A Puppet agent path is served

- **WHEN** a client requests `GET /puppet-ca/v1/certificate/ca` from the handler
- **THEN** the CA certificate is returned as PEM, matching the Puppet wire contract

#### Scenario: Admin routes require a verified client certificate

- **WHEN** a `certificate_status` admin route is called without a CA-verified
  client certificate
- **THEN** the handler responds 403

### Requirement: Standalone serving with mTLS

`*CA` SHALL expose `ServerTLSConfig() *tls.Config` (CA-signed leaf, `ClientCAs`
= the CA, verify-client-if-given so fresh agents can bootstrap without a cert)
and `ListenAndServe(addr) error` for standalone operation.

#### Scenario: An agent bootstraps over the standalone server

- **WHEN** a fresh agent with no certificate submits a CSR to a server started by
  `ListenAndServe`
- **THEN** the submission is accepted (the listener does not require a client cert)

### Requirement: Admin operations

`*CA` SHALL expose `Sign(name, opts)`, `Revoke(name)`, `Clean(name)`, and
`Statuses()` (returning the public `ca.Status` type) for managing issued
certificates. Each wire DTO (`Status`, `DesiredState`) SHALL have exactly one
underlying declaration in the module; exposing an internal declaration through
a public type alias is permitted, and hand-written field-copying translators
between twin declarations SHALL NOT exist.

#### Scenario: Sign then revoke

- **WHEN** a pending CSR is signed via `Sign` and later revoked via `Revoke`
- **THEN** the certificate is issued, then its serial appears in the CRL and its
  status reports revoked

#### Scenario: Status type is usable by external consumers

- **WHEN** an external module imports `ca` and calls `Statuses()`
- **THEN** it can reference the `ca.Status` type by name, access all its fields,
  and marshal it to the same JSON the wire produces

### Requirement: Autosign and SAN policy options

`Options.AutosignAll` SHALL cause every valid incoming CSR to be signed
immediately, and `Options.AllowAltSAN` (default false, matching puppetserver)
SHALL control whether agent-requested subjectAltNames are honored.

#### Scenario: SANs are dropped by default

- **WHEN** `AllowAltSAN` is false and an agent CSR requests a subjectAltName
- **THEN** the issued certificate omits that SAN

### Requirement: Puppet wire compatibility is preserved

The CA half SHALL remain wire-compatible with a real puppetserver; the existing
`./interop.sh` proof SHALL pass unchanged.

#### Scenario: Interop proof passes

- **WHEN** `./interop.sh` runs against the refactored CA-backed binary
- **THEN** a real Puppet agent/CA interaction succeeds as before

### Requirement: Revocation is enforced at the TLS handshake

The standalone server SHALL reject a presented client certificate whose serial
appears on the current CRL, so that revoking a certificate removes its access on
subsequent connections. The check SHALL read the CA's own CRL and SHALL be
additive: a certificate not on the CRL is unaffected.

#### Scenario: A revoked client certificate is refused

- **WHEN** a certificate is revoked and its holder then opens a new mTLS
  connection to the standalone server
- **THEN** the TLS handshake is rejected on every route, including the admin API

#### Scenario: A non-revoked client is unaffected

- **WHEN** a certificate that is not on the CRL connects
- **THEN** the handshake succeeds as before

### Requirement: Revocation state is never silently lost

Reading the CRL SHALL distinguish "no revocations yet" from an unreadable or
corrupt CRL. `Revoke` SHALL fail loudly rather than rewrite the CRL from an empty
list, and status reporting SHALL surface the error rather than report a revoked
certificate as signed.

#### Scenario: Revoke refuses to run against a corrupt CRL

- **WHEN** `ca_crl.pem` is truncated or unparseable and `Revoke` is called
- **THEN** `Revoke` returns an error and does not overwrite the CRL, so prior
  revocations are preserved

#### Scenario: Status surfaces a corrupt CRL

- **WHEN** the CRL cannot be parsed and a certificate's status is requested
- **THEN** the operation returns an error instead of reporting the certificate as
  signed

### Requirement: Admin revoke-then-clean surfaces revoke failures

The CA SHALL surface a real `Revoke` failure before removing the signed
certificate when cleaning a certificate that should also be revoked (HTTP
`DELETE certificate_status` and the offline `clean` action); only a "not found"
result SHALL be ignored.

#### Scenario: A failing revoke aborts the clean

- **WHEN** `Revoke` fails for a reason other than "not found" (for example the CRL
  cannot be written) during a revoke-then-clean
- **THEN** the operation returns an error and does not delete the signed
  certificate while reporting success

### Requirement: Durable cadir writes are crash-safe

The CA SHALL write its durable state — the serial file, the CRL, signed
certificates, and the server leaf certificate and key — so that a crash or a
failed write cannot leave a truncated or corrupt file in place of a valid one.
`Init` SHALL publish its "already initialized" marker only after all other CA
state is durably written.

#### Scenario: A failed write preserves the prior file

- **WHEN** a write of the serial file or CRL is interrupted before it completes
- **THEN** the previous contents remain intact and signing/revocation continue to
  work rather than failing on a corrupt file

#### Scenario: Interrupted Init does not wedge the directory

- **WHEN** `Init` is interrupted after writing some CA files but before others
- **THEN** the directory is not left in a state that both `Init` refuses and
  `Open` cannot load

### Requirement: The standalone server bounds request time

`ListenAndServe` SHALL set read, write, and idle timeouts in addition to the
header timeout so that a slow client cannot pin a connection and its goroutine
indefinitely.

#### Scenario: A slow request body does not pin a connection forever

- **WHEN** a client sends a request body far more slowly than the configured read
  timeout
- **THEN** the server closes the connection instead of holding it open
  indefinitely

### Requirement: Internal errors are not disclosed to clients

Handler responses for unexpected internal failures SHALL return a generic error
to the client and log the detail server-side, rather than echoing raw error
strings (which can reveal cadir filesystem paths) to unauthenticated callers.

#### Scenario: An internal read error does not leak a path

- **WHEN** an unauthenticated route fails on an internal I/O or permission error
- **THEN** the client receives a generic 500 and the detailed error is only logged
  server-side

### Requirement: Reserved and unroutable certnames are rejected

The CA SHALL reject the reserved certname `ca` (which collides with the CA
certificate route and the agent CA-pin path) and SHALL bound certname length so
the on-disk `<name>.pem` filename fits a filesystem name component.

#### Scenario: The reserved certname is rejected

- **WHEN** a CSR is submitted for certname `ca`
- **THEN** it is rejected rather than written as `signed/ca.pem`

#### Scenario: An over-length certname is rejected

- **WHEN** a certname is long enough that appending `.pem` would exceed the
  filesystem's name limit
- **THEN** it is rejected at validation rather than failing later on a file
  operation

### Requirement: A reused server leaf must cover the requested hostnames

When reusing a persisted server certificate, the CA SHALL verify it still covers
every requested hostname and SHALL re-mint it otherwise, so a hostname or alias
change does not leave the server presenting a stale leaf that agents cannot
verify.

#### Scenario: A stale server leaf is re-minted

- **WHEN** the server starts with a hostname not covered by the cached
  `server_crt.pem`
- **THEN** the CA issues a new server leaf covering the requested names instead of
  serving the stale one

### Requirement: Autosign policy execution is bounded and observable

Autosign policy execution SHALL be bounded by its timeout even when the policy
leaves a descendant process holding its output streams, and policy denials and
errors SHALL be logged for operators with the captured bounded stderr.

#### Scenario: A policy that spawns a lingering child still times out

- **WHEN** a configured policy exits but leaves a background descendant holding
  the policy's stdout/stderr and the timeout elapses
- **THEN** policy evaluation returns a fail-closed error near the timeout without
  leaking the calling goroutine

#### Scenario: Denials and errors are logged

- **WHEN** a policy denies a CSR or fails to execute
- **THEN** the outcome is logged with the certname and the captured bounded stderr

### Requirement: Status wire JSON field names are pinned

The literal JSON field names of the `certificate_status` response
(`name`, `state`, `fingerprint`, `fingerprints`, `subject_alt_names`,
`dns_alt_names`, `serial_number`, `not_before`, `not_after`,
`authorization_extensions`) and of the `desired_state` request body
(`desired_state`, `dns_alt_names`, `cert_ttl`) SHALL be asserted by a test
against fixed JSON text that does not derive its expectations from the DTO
declarations, so a tag change cannot silently alter the Puppet-compatible wire
format.

#### Scenario: A response tag change fails the golden test

- **WHEN** a JSON tag on the status DTO is renamed
- **THEN** the golden-JSON test fails even though all self-referential
  encode/decode tests still pass

#### Scenario: Omitempty behavior is pinned

- **WHEN** a status has no serial number and no authorization extensions
- **THEN** the golden test asserts `serial_number` is absent (omitempty) while
  `authorization_extensions` remains present as an empty object, matching the
  current wire behavior exactly

