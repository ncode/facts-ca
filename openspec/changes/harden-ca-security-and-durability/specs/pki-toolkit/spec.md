## ADDED Requirements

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
