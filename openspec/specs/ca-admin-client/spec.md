# ca-admin-client Specification

## Purpose
Remote administration of a Puppet-compatible CA over the CA v1 wire: a concrete
client in the `ca` facade covering the full admin surface with caller-supplied
transport, created by archiving change add-ca-admin-client.
## Requirements
### Requirement: Remote CA administration over the Puppet CA v1 wire

The `ca` package SHALL provide a concrete `Client` that administers a remote
Puppet-compatible CA over the CA v1 protocol, covering the full mTLS-gated
admin surface: list statuses, get a single status, sign a pending CSR, revoke a
certificate, clean a certificate, and delete a pending CSR. Method signatures
SHALL use the public `ca.Status`/`ca.DesiredState` types and accept a
`context.Context`.

#### Scenario: Listing certificate statuses

- **WHEN** `Statuses(ctx)` is called against a CA with signed and pending
  certificates
- **THEN** it returns the decoded `[]ca.Status` the `certificate_statuses`
  route serves

#### Scenario: Signing a pending CSR remotely

- **WHEN** a CSR is pending and `Sign(ctx, name)` is called
- **THEN** the CA transitions the certificate to signed and a subsequent status
  query reports `signed`

#### Scenario: Context cancellation aborts a request

- **WHEN** the context is cancelled while a request is in flight
- **THEN** the method returns promptly with a context error

### Requirement: Wire fidelity is preserved byte-for-byte

The client SHALL produce the same wire bytes as today's CLI for the operations
the CLI implements: routes under the CA v1 base path with the certname
path-escaped; `PUT certificate_status` bodies of the form
`{"desired_state":"signed"}` or `{"desired_state":"revoked"}` with
`Content-Type: application/json` (optional fields omitted); GET requests
sending the existing `Accept: text/plain` header even for JSON endpoints; and
200 and 204 both accepted as success for state changes.

#### Scenario: Sign sends the frozen admin body

- **WHEN** `Sign(ctx, name)` executes
- **THEN** the wire carries `PUT .../certificate_status/<escaped-name>` with
  `Content-Type: application/json` and exactly `{"desired_state":"signed"}`

#### Scenario: A 204 state change is success

- **WHEN** the server answers a revoke with HTTP 204
- **THEN** the client reports success, matching current CLI behavior

### Requirement: Transport is caller-supplied

The client SHALL make no TLS or transport decisions: its constructor takes a
caller-supplied `*http.Client`, so an enrolled identity's mTLS client, the
CLI's pinned-ServerName client, or a test client are all valid transports, and
moving the CLI onto the library changes no observable binary behavior.

#### Scenario: An enrolled identity administers the CA

- **WHEN** a consumer passes its `Identity`'s mTLS `*http.Client` and calls an
  admin method against a CA that authorizes CA-signed clients
- **THEN** the operation succeeds with the identity's certificate presented

#### Scenario: The CLI keeps its exact transport

- **WHEN** `facts-ca-cli ca` commands run through the library client
- **THEN** the underlying transport is the CLI's current one (no proxy support,
  pinned ServerName, 30s timeout), byte-identical behavior included

### Requirement: Responses are bounded with an explicit error

The client SHALL cap response bodies at the library's response-size bound and
SHALL return an explicit oversize error rather than silently truncating,
matching the agent half's behavior.

#### Scenario: An oversized response is an error

- **WHEN** a response body exceeds the bound
- **THEN** the method returns an error naming the oversize condition instead of
  processing a truncated body

### Requirement: Admin wire coverage through the real handler

The client's test suite SHALL exercise all six admin operations through
`ca.Handler()` against a real store, pinning the request bodies, content
types, and status-code handling — including the sign and revoke wire paths
that no shell-script gate exercises.

#### Scenario: Sign and revoke are wire-tested

- **WHEN** the client test suite runs
- **THEN** sign and revoke round-trip through the real handler and their wire
  bytes are asserted, closing today's coverage hole
