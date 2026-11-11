# Named TLS, identity recovery and watchdog supervision

## Qualified local profile

The retained 9 November runs were independently verified on 12 November 2026.
They use local private-CA names `console.jiro.test` and `idp.jiro.test`, real
Keycloak 26.8.1 with MariaDB 11.4.13, and isolated webhook receivers. Application
names are `application.test` and `portal.test`. Image digests are pinned in
`tools/application-check/images.lock.json`. These are lab choices. No organization
DNS, public certificate authority, human notification destination or business
pilot is configured by this qualification.

This increment fixes a runtime monitoring gap. The management listener already
watched and audited certificate replacement, but its certificate health was
absent from gateway health and status. The gateway now reports
`administration_certificate_healthy`, `/status` includes
`administration_certificate`, and metrics expose `openwaf_admin_tls_enabled`,
`openwaf_admin_tls_healthy`, `openwaf_admin_tls_expiring`, and leaf/chain expiry
timestamps. A warning or rejected reload degrades health while readiness and a
previously valid serving certificate remain available. Renewal recovers health.

The resulting Linux amd64 candidate is distinct from the earlier business-
endurance package. Its package SHA-256 is
`d8414dc620a25eb5336c119a2b3a73cd96dc51be5629f7230c23c816cdecde64`.
Its server SHA-256 is
`9dfe4297725c8e6374a85df7d62b7400461a468b6f2cffed0dd3428dd8b5623c`.
Full Windows and native Linux tests, vet and all 5,193 CRS cases pass on each
platform. Operational harness fixes made afterward have separate frozen sources.

## TLS and provider recovery

`m4-deployment-recovery-039d3969` passes the native drill and independent
`scripts/check-deployment-recovery-evidence.py` verification. It checks:

- Verified HTTPS rejects an untrusted CA and a wrong hostname.
- Seven-day proxy and management certificates raise expiry health warnings.
  Expired proxy material and invalid management key material reject, valid
  serving material remains available, and renewal recovers health.
- Confidential-client OIDC uses PKCE and provider OTP assurance. The local
  assignment grants only viewer access to one application before and after
  recovery. A provider role cannot elevate the local assignment.
- With the provider stopped, the WAF restarts, local enforced administrator
  TOTP works, protected traffic works, and a new provider login fails.
- Provider schema/data import into a distinct database volume and a distinct
  Keycloak container preserves signing keys and issuer identity. WAF state,
  accounts, TLS trust, client secret and service credentials restore to new
  paths. The original TLS and client-secret paths are removed from active use.
- Two pre-checkpoint security events survive byte-for-byte. One was delivered
  before backup and one remained in the durable export outbox. Both are
  delivered after restoration, followed by two new blocks. All four receiver
  payloads match, both final outboxes drain, and 81 audit records reconcile.

The independent checker accounts for the exact union of received and pending
records at backup, then requires all records at the final receiver. Its
regression rejects an unaccounted event, altered payload and pending final
delivery. Seven false qualification claims also reject. Recovery of a pending
event is evidence of replay, rather than evidence that the checkpoint had an
empty outbox.

Private captures include CA/client keys, tokens and provider SQL. They stay
outside the public source tree. The checker verifies certificate chains and
key correspondence, captured SQL bytes, signing keys, checkpoint hashes,
credential permissions, local MFA state, service paths and receiver databases.
This is protocol-client qualification. A browser login/recovery rehearsal on
the chosen business deployment remains required.

## Independent watchdog supervision

`m4-alerts-b4c7d926` passes native and independent verification on the same new
candidate. Fifteen fault cases pass, with 16 primary alert transitions
acknowledged, two retry identities deduplicated, seven security events and 33
audit records reconciled. One intentional disk-full write is unacknowledged
and explicitly counted. Fourteen false qualification claims reject.

The new supervisor uses a separate system account, credential, destination and
durable outbox. It reads the primary watchdog database without write access or
access to the primary webhook token. Shipped timers demonstrate six secondary
firing/recovery transitions for a missing watchdog, sustained primary delivery
stagnation, and unreadable primary state. Missing/stalled conditions wait more
than 180 real seconds. Primary polling alone cannot conceal blocked delivery.
Queue-stall age starts when the supervisor observes the oldest pending identity.

The primary outbox now obtains its observation time after acquiring the SQLite
write lock. This avoids a false clock-reversal error when another writer held
the lock. The supervisor similarly refreshes time after reading concurrently
committed primary state. Regressions cover both timing conditions.

Deployment instructions are in [Pilot alerts](PILOT-ALERTS.md). A second local
process cannot detect complete host loss while that host is unavailable. An
external monitor and actual recipient delivery remain pilot entry requirements.

## Reproduction and remaining gates

On an explicitly owned, idle Ubuntu 24.04 amd64 fixture, use
`scripts/qualify-deployment-recovery.py` and `scripts/qualify-m4-alerts.py` with
the reviewed package. They change the owned fixture's services and containers.
Review `--help`, retain its credentials privately and never target a production
host. Independently check each resulting `result.json` with the matching
`check-deployment-recovery-evidence.py` or `check-alert-evidence.py`, supplying
`--package` with the exact archive. Neither checker needs to boot the VM.

Earlier attempts remain failed evidence. They exposed missing override-directory
creation, exhausted fixture start limits, and incorrect collector database or
sandbox restoration paths. Focused regressions cover those corrections. An
attempt whose shared source changed during measurement remains invalidated.

Earlier full business endurance, fresh-host business recovery and power-cut/
upgrade qualification identify the preceding `f7efe1e9` package. Repeat the
package-sensitive gates on this new candidate before release or pilot entry.
Actual host sizing, DNS/trust/IdP recovery, browser qualification, human alert
delivery, external supervision, independent security review and the reviewed
30-day observation window remain open. M4 remains open.
