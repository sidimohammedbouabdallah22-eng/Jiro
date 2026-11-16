# Named TLS, identity recovery and watchdog supervision

## Retention-index package, 16 November 2026

Named private-CA/Keycloak recovery `f6fb9ae4` and alert/watchdog capture
`61d745a3` pass independent verification on package `29a27ddc...`.
Protocol and Chromium authentication, provider outage/local MFA recovery,
restored provider signing keys/client credentials, certificate chain and
hostname rejection, service hardening and exact event/audit delivery verify.
The fault drill accepts 15 cases and shipped timer/watchdog supervision.
Both runs finish with the owned VM powered off. Actual business DNS/trust,
provider, recipient delivery and off-host supervision remain open.
[Current evidence and scope](M4-RETENTION-DEPLOYMENT.md).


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
The original run is protocol-client qualification. The new automated reference
browser rehearsal now passes all four before/outage/after-restoration phases,
with private NSS trust and no TLS bypass, scoped SSO and local MFA recovery.
Four security events and 107 audit records verify; twelve invalid claims reject.
This remains a local headless functional reference, with retained guest kernel/
boot failures. The chosen business deployment's browser/trust/factor rehearsal
remains required. [Browser proof, reproduction and limits](M4-BROWSER-IDENTITY.md).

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

### New-candidate endurance repeat and clock finding

`m4-business-abuse-336b7faa` completes a one-minute baseline and four five-minute
abuse phases on the new candidate. Independent verification reconciles 19,378
requests, 336 browser sessions, 178 exact uploads totaling 127,590,400 bytes,
and 5,963 occurrences in 1,567 identical sender/receiver records. All 417 prior
files verify and 49 previously refused files remain absent. Browser responsiveness
and integrity gates pass, with zero event loss, failed writes or ingest timeouts.

The run **fails endurance qualification**. Its four abuse phases lack complete
native resource windows. Against 300 Windows seconds, guest monotonic time
advances about 280–290 seconds. A separate 90-second observation finds raw time
tracking Windows while adjusted monotonic time advances only about 86 seconds.
Read-only kernel state shows a 9,167-microsecond tick, and a bounded diagnostic
trace observes both `chronyd` and `systemd-timesyncd` adjusting the shared clock.
These observations support a competing-time-synchronization diagnosis. They do
not establish a WAF CPU regression or a qualified capacity result.

The independent checker now excludes samples taken after each phase ended.
Previously, a later phase could supply the missing tail of an earlier window
when replaying the final resource capture. A regression rejects that borrowing.
The failed run's immutable report and captures retain their original outcomes.

The owned Jiro WSL fixture's `systemd-timesyncd` service is disabled so that it
uses the host-provided clock. Other distro configuration and the Windows clock
are unchanged. This follows [Ubuntu's WSL time-sync guidance](https://ubuntu.com/wsl/docs/stable/explanation/time-sync/)
and is specific to this disposable WSL profile. Native Linux deployments still
need their reviewed time-synchronization configuration.

Before future WSL workload traffic, a read-only preflight records three guest
observations spanning two 30-second host intervals. Monotonic and raw deltas
must fit the host request-time brackets within 100 ms, and wall time within
250 ms. Observations taking over 500 ms or a changing clocksource reject.
The independent checker recomputes this result from captured samples. The
existing phase/window gates remain in force after preflight. The passing local repeat below meets that requirement.
The runner never changes time services automatically. Older cold fixture
exports predate this setting, so review time synchronization again after
restoring a WSL lab. The corrected fixture passes both initial 30-second clock
windows in run
`m4-business-abuse-f8a8d81a`. All five workload phases then pass every browser,
coverage, responsiveness, resource and integrity gate. The independent checker
verifies 19,346 requests, 336 sessions, 178 exact uploads totaling 127,590,400
bytes, and 5,868 occurrences in 1,769 identical sender/receiver records. All 595
prior files verify and 49 refused files remain absent. Loss, write failures and
ingest timeouts are zero, the outbox drains and the owned distro stops cleanly.

All 21 native minute windows have complete evidence. Maximum sampling gap is
1.009 seconds. The busiest minute uses 79.44% of the four-CPU allocation against
an 80% qualification cap. This is narrow qualification margin. Selected-host
capacity, repeatability under changing application state and a business pilot
remain necessary. No cap was raised to obtain this pass.

| Phase | Navigation p95 ms | File p95 ms | All gates |
| --- | ---: | ---: | --- |
| Baseline | 2026.373 | 3355.584 | Pass |
| ERP abuse | 1059.073 | 3520.463 | Pass |
| Storefront abuse | 1159.771 | 4432.232 | Pass |
| Simultaneous abuse | 1250.159 | 4860.860 | Pass |
| Shared-source abuse | 1321.081 | 6487.601 | Pass |

All 71 focused Python regressions pass, including slow-clock rejection and
refusal to borrow resource samples from the following phase. The frozen
qualification sources include the clock preflight module.
`scripts/check-browser-clock-negatives.py` rejects twelve forged clock, resource,
delivery, package and outcome claims against this passing capture. It changes
only the report read in memory and verifies that the original report is unchanged.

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
upgrade qualification identify the preceding `f7efe1e9` package. The exact-build fresh-OS coordinated business
recovery repeat now passes native
and independent verification (`m4-fresh-business-d33266e0`), with both databases,
application volumes, all existing/new files and security records verified.
[Business evidence and limits](M4-BUSINESS-RECOVERY.md).
Its business/endurance repeat is verified above; the
new power-cut/replacement/upgrade/rollback repetition is recorded in
[M4 recovery evidence](M4-RECOVERY-REHEARSAL.md).
Actual host sizing, DNS/trust/IdP recovery, browser qualification, human alert
delivery, external supervision, independent security review and the reviewed
30-day observation window remain open. M4 remains open.
