## MODIFIED Requirements

### Requirement: Admin revoke-then-clean surfaces revoke failures

`*ca.CA.Clean(name)` SHALL be the canonical in-process clean lifecycle
operation. Within one loaded CA instance it SHALL serialize observation,
revoke-if-signed, and removal of the signed certificate and pending CSR under
the CA store lock. HTTP `DELETE certificate_status` and the offline `clean`
action SHALL delegate to that operation. A real revocation failure SHALL abort
artifact removal; only the absence of a signed certificate SHALL be ignored for
the revocation step. Existing HTTP, remote-client, and offline-CLI contracts
SHALL remain unchanged.

#### Scenario: A newly revoked signed certificate is removed

- **WHEN** `Clean` is called for a name with a signed certificate whose serial
  is not yet in a healthy CRL
- **THEN** the certificate serial is present exactly once in the CRL before the
  signed certificate and any pending CSR are removed

#### Scenario: A pending request is cleaned independently of CRL health

- **WHEN** `Clean` is called for a name with only a pending CSR while the CRL is
  missing or unreadable
- **THEN** the pending CSR is removed successfully without reading or rewriting
  the CRL

#### Scenario: An already-revoked certificate is cleaned idempotently

- **WHEN** `Clean` is called for a signed certificate whose serial is already in
  the CRL
- **THEN** the artifacts are removed without adding a duplicate serial or
  rewriting the CRL

#### Scenario: A failing revoke aborts the clean

- **WHEN** revocation fails for a reason other than the absence of a signed
  certificate, such as an unreadable CRL or a CRL write failure
- **THEN** `Clean` returns an error with `revoke:` context and does not remove the
  signed certificate or pending CSR

#### Scenario: A deletion failure retains the revoked certificate

- **WHEN** a signed certificate's previously unlisted serial is successfully
  revoked but removing an artifact fails
- **THEN** `Clean` returns the deletion error, the certificate serial remains in
  the CRL exactly once, and the signed certificate remains present

#### Scenario: A missing name preserves the not-found contract

- **WHEN** `Clean` is called for a name with neither a signed certificate nor a
  pending CSR
- **THEN** the direct API returns `ca.ErrNotFound`, HTTP returns 404 with
  exactly `not found\n`, the remote client returns exactly
  `server returned 404`, and the offline CLI exits 1 without a success line and
  writes a diagnostic containing `clean <name>: not found` to stderr

#### Scenario: Repeated clean becomes not found

- **WHEN** a successful clean is immediately repeated for the same name
- **THEN** the second operation follows the missing-name contract without
  adding another CRL entry

#### Scenario: Adapter success behavior remains stable

- **WHEN** a pending, signed, or already-revoked name is cleaned through HTTP,
  the remote client, or the offline CLI
- **THEN** the same canonical lifecycle runs and the surface retains its
  existing success contract: HTTP 204 with an empty body, a nil client error for
  HTTP 200 or 204, or CLI exit 0 with stdout exactly `<name>: cleaned\n`

#### Scenario: Adapter revocation failure behavior remains stable

- **WHEN** canonical clean fails during revocation through HTTP, the remote
  client, or the offline CLI
- **THEN** HTTP returns 500 with exactly `internal server error\n`, the client
  returns exactly `server returned 500`, and the CLI exits 1 without a success
  line and writes a diagnostic containing `clean <name>: revoke: <cause>` to
  stderr, without deleting the signed certificate or pending CSR

#### Scenario: Policy approval cannot issue an unrevoked deleted certificate

- **WHEN** policy approval and `Clean` overlap for the same pending name within
  one loaded CA instance
- **THEN** either clean removes the request before signing or clean revokes the
  issued certificate before removing it; the outcome SHALL NOT be a newly
  issued certificate deleted without its serial in the CRL
