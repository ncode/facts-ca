# agent-enrollment Specification

## Purpose
TBD - created by archiving change toolkit-refactor. Update Purpose after archive.
## Requirements
### Requirement: Enroll an identity from a Puppet-compatible CA

The `agent` package SHALL provide `Enroll(ctx, Config) (*Identity, error)` that
obtains a CA-signed certificate for the configured certname over the Puppet CA v1
protocol, generating an RSA key and CSR and retrieving the signed certificate.

#### Scenario: Successful enrollment against an autosigning CA

- **WHEN** `Enroll` is called with a reachable CA, a certname, and a trust setting
- **THEN** it returns an `*Identity` holding the issued certificate, its private
  key, and the pinned CA certificate

#### Scenario: Certname defaults to host FQDN

- **WHEN** `Config.Certname` is empty
- **THEN** enrollment uses the host FQDN as the certname

### Requirement: Explicit CA trust

`Enroll` SHALL NOT trust an unverified CA silently. Trust SHALL be established
either by a pin (`Config.CACert` PEM or `Config.CAFingerprint`) or by an explicit
`Config.TrustOnFirstUse` opt-in. The pin/fingerprint SHALL identify the first
certificate of the response, and the trusted material SHALL be that certificate
together with a valid issuer chain — each certificate signed by the next, so a
real CA bundle (e.g. puppetserver's issuing+root pair) is preserved. A
certificate that is not part of that chain SHALL cause the whole response to be
rejected (fail closed), never widening the trust pool.

#### Scenario: Pinned CA fingerprint mismatch is rejected

- **WHEN** `Config.CAFingerprint` is set and the fetched CA certificate's
  fingerprint does not match
- **THEN** `Enroll` returns an error and performs no enrollment

#### Scenario: No pin and no TOFU is an error

- **WHEN** neither a CA pin nor `TrustOnFirstUse` is provided
- **THEN** `Enroll` returns an error without contacting the CA insecurely

#### Scenario: Trust-on-first-use is opt-in

- **WHEN** `Config.TrustOnFirstUse` is true and no pin is given
- **THEN** `Enroll` fetches the CA certificate on first contact and adopts it

#### Scenario: An unrelated appended certificate is rejected

- **WHEN** `Config.CAFingerprint` is set and the fetched CA response contains the
  fingerprinted certificate followed by an additional attacker-supplied
  certificate that did not sign it
- **THEN** enrollment fails and no certificate from that response is trusted or
  persisted (the appended certificate cannot widen the trust pool)

#### Scenario: A legitimate issuer chain is preserved

- **WHEN** the fetched CA response is a real CA bundle whose first certificate is
  signed by the next (e.g. an issuing CA followed by its self-signed root)
- **THEN** the whole bundle is trusted and persisted, so a certificate issued by
  the issuing CA validates up to the root

### Requirement: Optional disk persistence

`Config.Dir` SHALL be optional. When set, enrollment reads and writes a
Puppet-compatible ssldir at that path and reuses an existing identity. When
empty, enrollment is ephemeral: the identity exists only in memory and nothing is
written to disk.

#### Scenario: Disk mode reuses an existing certificate

- **WHEN** `Config.Dir` points at an ssldir already containing a signed cert and key
- **THEN** `Enroll` loads and returns that identity without submitting a new CSR

#### Scenario: Ephemeral mode writes nothing

- **WHEN** `Config.Dir` is empty
- **THEN** `Enroll` completes without creating files and returns the in-memory identity

### Requirement: Trusted-fact extension requests

The agent SHALL embed `Config.Extensions` as extension requests in the submitted
CSR. Keys MAY be Puppet trusted-fact short names (such as `pp_role`) or dotted
OIDs under the Puppet extension arc.

#### Scenario: Extensions are sent in the CSR

- **WHEN** `Config.Extensions` contains `pp_role=web`
- **THEN** the submitted CSR carries the corresponding extension request and the
  issued certificate carries it when the CA copies it

### Requirement: Identity yields client and server mTLS transport

`*Identity` SHALL expose `ClientTLSConfig(serverName)` (outbound: presents the
enrolled cert, verifies the server against the pinned CA) and `ServerTLSConfig()`
(inbound: presents the enrolled cert, `ClientCAs` = pinned CA,
`RequireAndVerifyClientCert`), plus `HTTPClient()`, `Listener(addr)`, and raw
accessors. The TLS configs SHALL read the current certificate via
`GetCertificate`/`GetClientCertificate` callbacks so a future renewer can rotate
it without an API change.

#### Scenario: Inbound mTLS rejects an unsigned client

- **WHEN** a peer without a CA-signed certificate connects to a listener built
  from `ServerTLSConfig()`
- **THEN** the TLS handshake is rejected

#### Scenario: Outbound mTLS authenticates to a peer

- **WHEN** `HTTPClient()` calls a server that requires client certs from the same CA
- **THEN** the request succeeds with the enrolled identity presented

### Requirement: Issued certificate is validated before adoption

Before adopting a fetched certificate, `Enroll` SHALL verify it chains to the
pinned CA, matches the requested certname, and matches the locally generated
private key.

#### Scenario: Mismatched certificate is refused

- **WHEN** the CA returns a certificate whose public key does not match the local key
- **THEN** `Enroll` returns an error and does not adopt the certificate

### Requirement: Library does not print and is cancellable

`Enroll` SHALL NOT write to stdout/stderr; it returns errors and accepts an
optional `*slog.Logger`. Waiting for a pending certificate SHALL honor `ctx`
cancellation and `Config.WaitForCert`.

#### Scenario: Context cancellation stops waiting

- **WHEN** the certificate is not yet signed and `ctx` is cancelled while polling
- **THEN** `Enroll` returns promptly with a context error

### Requirement: Identity transport can reject revoked peers

`*Identity`'s `ClientTLSConfig` and `ServerTLSConfig` SHALL reject a presented
peer certificate whose serial appears on the identity's known certificate
revocation list. When no CRL is available to the identity, the transport SHALL
behave as it does today (pinned-CA chain verification only).

#### Scenario: A revoked peer is refused

- **WHEN** an identity holds a CRL listing a peer certificate's serial and that
  peer connects over a transport built from the identity's TLS config
- **THEN** the handshake is rejected

#### Scenario: No CRL preserves current behavior

- **WHEN** an identity has no CRL and a validly CA-signed peer connects
- **THEN** the handshake succeeds as before

### Requirement: Agent store preserves an existing key and writes durably

The agent ssldir store SHALL be the sole component that reads and writes ssldir
files: the enrollment flow SHALL obtain stored certificate, private key, CA
certificate, CRL, and CSR content through the store rather than by raw file
access to store paths. The store SHALL regenerate the private key only when it
is absent, not on a transient read failure, and SHALL write the private key,
public key, certificate, CA certificate, CRL, and CSR durably so an interrupted
write cannot leave a corrupt file in place of a good one.

Store reads SHALL keep "not found" detectable via `errors.Is(err,
os.ErrNotExist)` so the not-provisioned fast paths still work; a corrupt stored
certificate or key SHALL surface a loud error; a missing or unreadable stored
CRL SHALL remain non-fatal (enrollment proceeds without it).

#### Scenario: A read error does not destroy an existing key

- **WHEN** the stored private key exists but a read of it fails for a reason other
  than "not found"
- **THEN** enrollment returns the error and does not generate or overwrite the key

#### Scenario: Interrupted write leaves the prior file intact

- **WHEN** a store write is interrupted before it completes
- **THEN** the previously stored file is left unchanged rather than truncated

#### Scenario: A corrupt stored certificate surfaces an error

- **WHEN** the ssldir contains a certificate file that cannot be decoded during
  disk reuse
- **THEN** enrollment returns an error naming the failure rather than silently
  re-enrolling

#### Scenario: A missing or unreadable CRL is non-fatal

- **WHEN** the ssldir has no `crl.pem`, or the stored CRL cannot be read or parsed
- **THEN** enrollment and identity construction proceed without a CRL, as today

### Requirement: Stored certname discovery

The agent store SHALL discover the certname of the sole stored identity in an
ssldir: when the certs directory contains exactly one certificate file other
than the CA certificate, discovery SHALL return its base name; when it contains
none or several, discovery SHALL return nothing so the caller can fall back to
the host FQDN. Discovery SHALL skip directories, skip `ca.pem`, and consider
only `.pem` files.

#### Scenario: A single stored identity is discovered

- **WHEN** the ssldir certs directory contains `ca.pem` and `node1.test.pem`
- **THEN** discovery returns `node1.test`, so CLI commands run without
  `--certname` operate on that identity

#### Scenario: An ambiguous ssldir yields no discovery

- **WHEN** the certs directory contains two non-CA certificate files
- **THEN** discovery returns nothing and the caller falls back to the host FQDN

