# Bounded untrusted audit admission and recovery headroom

This source batch starts from d6a5656b2eaadca7d5946d31b1ace5ed8be1c12b.
It mitigates the unauthenticated audit-exhaustion path reproduced in
[administration availability](M4-ADMIN-AVAILABILITY.md). It does not implement
online rollover, delete records or qualify a new deployed executable.

## Admission contract

Origin, JSON content-type, authentication and permission rejection happen before
privileged API intent admission. Rejected mutations can produce one canonical
request.denied record rather than an intent/outcome pair. Denials and new
unauthenticated authentication intents share a journal-wide allowance of 120
admissions per process-local one-minute window. Already-admitted outcomes do not
compete for that allowance. A refused public authentication admission returns
429 for the rate ceiling or 503 for insufficient audit capacity, before issuing
a session or performing a privileged mutation.

Rejected requests still receive their appropriate denial status when their
denial record cannot be admitted. These extra refusals increment the visible
audit_untrusted_rejected_total counter. This counter is volatile and resets on
restart; no per-attempt durable record is promised after admission is refused.
This limitation concerns refused management work, not accepted privileged
changes or data-plane security-event delivery. Storage I/O failures remain
visible as audit failure. No unaudited privileged-change fallback is added.

Public authentication remains in the untrusted class even if the request also
has a valid viewer session or automation bearer. Local login performs bounded,
strict JSON decoding and constant-time bootstrap-secret verification before
choosing its audit actor. Only a verified recovery credential receives trusted
audit admission. Credential authentication, MFA state advancement and session
issuance still require a committed intent. Passkey/OIDC starts and callbacks
retain their existing origin, cookie, nonce and credential checks.

## Byte reservations and warnings

The journal retains a one-MiB recovery headroom that new untrusted work cannot
consume. Every admitted intent additionally reserves MaxRecordBytes (2 KiB) for
one matching outcome. Other writes cannot spend these reservations. An outcome
must match the pending correlation and operation; it can complete even after
the public rate allowance or general free capacity has been consumed.

Quota rejection does not poison the journal as an I/O failure. Genuine write or
sync failures retain fail-closed behavior and the pending reconciliation state.
An oversized record retains the previous fail-closed behavior. The finite hard
limit still applies to trusted writes; when their remaining capacity is gone,
login and mutation are refused rather than acknowledged without audit.

Reservations and pending-intent gauges describe live handlers only. Restart
retains historical records but does not resume handlers, infer old outcomes or
reconcile incomplete historical intents. The byte-derived untrusted headroom
survives restart. The public rate window and refusal counter are process-local.

Bytes plus live reservations reaching 80% of the 32-MiB ceiling set a capacity
warning. Health becomes degraded while traffic readiness remains independent.
Status/metrics expose reserved bytes, live pending intents, capacity warning and
refused untrusted admissions. Existing operator checks can consume the health
warning; real recipient alert delivery requires new-candidate qualification.

## Evidence

- A 500-request invalid-origin flood persists 120 denial records and exposes
  380 refused audit admissions, without creating pending intents.
- A real near-capacity canonical journal retains the one-MiB recovery reserve
  through a 500-request flood and reopening of the journal. Reopening does not
  reset byte protection or alter the retained chain.
- A refused ordinary login creates no session or record. Valid bootstrap login
  and a policy change then succeed with six new records: login, request and core
  policy intent/outcome pairs. Live reservations return to zero.
- The retained first record and canonical hash chain remain unchanged/valid;
  application traffic stays ready while the capacity warning is visible.
- 120 simultaneous pending public intents complete their reserved outcomes
  after the new-intent allowance is exhausted. Admission/correlation errors
  cannot spend an unrelated outcome reservation.
- Injected outcome I/O failure remains fail-closed and exposes its live pending
  intent. A viewer session cannot bypass the public authentication allowance.
- The actual physical-limit fixture still refuses privileged login/mutations;
  authenticated bearer inspection and traffic remain available.

The focused checks and final Go suite pass on Windows amd64, including existing
audit export/replay, journal integrity and backup/upgrade tests. These runs do
not establish Linux deployment, race-detector or physical power-loss evidence.
Restricted logs and source bindings are under artifacts/m4-audit-admission-20261120.

## Remaining capacity work

This mitigates the untrusted-fill attack while preserving recovery room. It
does not make the finite journal inexhaustible: trusted activity or an already
full legacy journal still requires stopped-service archive/replay. S2's complete
capacity lifecycle therefore remains open. Exporter-lifetime acknowledgement
counts are not durable deletion watermarks; they must not authorize eviction.

Next qualify warning-to-maintenance behavior, then implement bounded archive
lifecycle with durable export/source/destination accounting and tested recovery
at crash boundaries. Publication durability/history work and a new candidate's
Linux and deployment regressions remain prerequisites before pilot entry.

## Native and reference follow-up

The corrective package now passes native Linux audit/gateway/recovery tests,
replica upgrade/rollback and reference deployment checks. Existing audit/account
state is preserved and fresh monitoring is healthy. The archive lifecycle remains
open; this reference deployment does not grant pilot entry.
[Exact subject and scope](M4-CORRECTIVE-DEPLOYMENT.md).

## Explicit archive maintenance follow-up

The stopped-service Linux archive/recovery path now has fresh complete receiver
replay, a retained immutable segment and linked successor, stable leases with
restart-safe ownership, directory synchronization and suffix-preserving retry.
Full-capacity, corruption/outage, ENOSPC and interrupted-publication cases pass.
A separately restored business baseline passes HTTPS/identity/canary restart and
linked-state backup/upgrade qualification. The CLI is installed on the reference;
its gateway/journal are unchanged. Automatic pruning and independent production
receiver retention are separate from this qualified maintenance path. C7 and M4
remain open. [Evidence and next gate](M4-AUDIT-ARCHIVE.md).
