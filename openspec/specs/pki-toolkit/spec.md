# pki-toolkit Specification

## Purpose
TBD - created by archiving change toolkit-refactor. Update Purpose after archive.
## Requirements
### Requirement: Public X.509 primitives

The `pki` package SHALL be public and provide standalone X.509 tooling: RSA key
generation, CSR creation (with extension requests), CA and leaf certificate
signing, CRL generation, certificate fingerprints, and PEM encode/decode.

#### Scenario: Generate a key, CSR, and signed leaf

- **WHEN** a caller generates a key, builds a CSR, creates a CA, and signs the CSR
  using only the `pki` package
- **THEN** the resulting leaf certificate verifies against the CA certificate

### Requirement: Encodings match OpenSSL/Puppet

PEM encodings SHALL byte-match what OpenSSL/Puppet produce: RSA private keys in
PKCS#1 (`RSA PRIVATE KEY`), public keys in PKIX (`PUBLIC KEY`), and certificates,
CSRs and CRLs in their standard PEM blocks.

#### Scenario: Private key round-trips as PKCS#1

- **WHEN** a generated RSA key is encoded and re-decoded with `pki`
- **THEN** the PEM block type is `RSA PRIVATE KEY` and the key is recovered intact

### Requirement: CRL numbers are monotonic

Successive CRLs issued by the same CA SHALL carry strictly increasing CRL
numbers, so a relying party never sees a reused or decreasing number when the CRL
is regenerated (including two regenerations within the same second or after a
clock rollback).

#### Scenario: Regenerating the CRL increases its number

- **WHEN** a CRL is generated and then regenerated (for example on a second
  revocation in the same second)
- **THEN** the second CRL's number is strictly greater than the first's

### Requirement: Certificate validity skew is bounded and configurable

Certificate issuance SHALL apply a bounded, configurable backdating skew to
`NotBefore` for both the CA certificate and issued leaves, defaulting to a small
clock-skew allowance rather than a fixed one-hour window.

#### Scenario: The backdate reflects the configured skew

- **WHEN** a certificate is issued with a configured skew
- **THEN** its `NotBefore` is backdated by that skew, and the default skew is a
  small allowance (not one hour)

