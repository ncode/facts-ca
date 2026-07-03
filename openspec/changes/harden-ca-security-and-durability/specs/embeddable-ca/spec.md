## ADDED Requirements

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
