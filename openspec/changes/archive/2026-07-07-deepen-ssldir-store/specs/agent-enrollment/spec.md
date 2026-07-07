## MODIFIED Requirements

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

## ADDED Requirements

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
