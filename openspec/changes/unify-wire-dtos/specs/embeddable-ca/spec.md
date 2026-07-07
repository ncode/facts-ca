## MODIFIED Requirements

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

## ADDED Requirements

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
