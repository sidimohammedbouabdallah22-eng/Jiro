# M4 pilot-entry review

The nine-minute policy history endurance run passed on the owned replica.
It completed 590 authenticated reads over the 1,000-revision chain, 1,080
page checks and 18 verified uploads. All 580 prior receipts were preserved
and the replica was restored and stopped. Next run a longer combined soak
with history-list and snapshot reads in the same workload. M4 remains open.
[Measured results](M4-HISTORY-ENDURANCE.md).


25 November 2026, policy history contention screen passed.
A five-minute run on the four-CPU, 4 GiB replica completed 294 authenticated
reads over a 1,000-revision chain alongside 600 page checks and ten verified
upload workflows. All 580 historical receipts were preserved. The highest
60-interval CPU average was 26.85%. Next run longer joint endurance with
policy reads in the workload. M4 and pilot entry remain open.
[Measurements and scope](M4-HISTORY-CONTENTION-SCREEN.md).


25 November 2026, original HTTPS screen passes with allocation accounting.
The unchanged 60/120/120-second schedule now has an explicit pinned mode
that verifies all workload components inside the four-CPU/four-GiB slice
and recomputes resource intervals from raw hierarchy evidence. Two full
captures pass. After correcting response-side refusal classification,
the final capture has 1,080 requests, 600 successful navigation checks,
ten verified/cleaned uploads and 394 exactly delivered security occurrences
in 286 new records. All 294 older collector receipts are preserved.
Retention-aware accounting verifies acknowledgement totals, fresh payload
digests and receipt history instead of demanding whole-table equality.
Navigation p95 is about 20 ms, upload p95 3.16 s, highest 60-interval CPU
average 30.76 percent and minimum allocation headroom about 2.13 GiB.
All 101 relevant Windows Python tests and 15 native Linux cases pass.
Temporary settings are restored, the replica is stopped and reference
monitoring/heartbeat are healthy. This is a short lab screen, not capacity
or long-endurance approval. Next qualify actual history/snapshot API
contention with a separate 1,000-revision business-policy fixture, then
repeat joint endurance. M4 and business-pilot entry remain open.
[Exact subject, measurements and scope](M4-HTTPS-ALLOCATION-SCREEN.md).


24 November 2026, allocation accounting qualified; HTTPS replay remains open.
The recorder now measures effective cgroup-v2 CPU and memory limits,
ancestor pressure and named process membership, rejecting invalid intervals.
Ten new tests, 80 reference regressions and native four-CPU/4-GiB and
half-CPU/128-MiB probes pass. These are short accounting checks.
A separate reference-VM discard stall required unclean recovery; discard
is disabled on that attachment and defaults off in new VM preparation.
HTTPS, business/identity checks and fresh monitoring recover on the same
gateway executable and policy. No zero-loss or endurance claim is made.
Next wire this accounting into the pinned original HTTPS screen/checker,
verify the complete workload placement and replay business/abuse traffic
with exact delivery accounting and full-history CPU competition. M4 stays open.
[Evidence, storage recovery and remaining gate](M4-CGROUP-ACCOUNTING.md).


24 November history update: the streaming/concurrency candidate is deployed with
unchanged policy/accounts and healthy history APIs, export and fresh monitoring.
Its exact pins supersede earlier active-build entries below. The measured CPU
trade-off must be covered by capacity replay; this does not grant pilot entry.
[Current subject and measurements](M4-HISTORY-VERIFICATION.md).


24 November update: the shutdown recovery has an explicit roughly 50-hour sample
gap, followed by healthy startup/application/identity/alert checks. The C7
publication candidate is now deployed; policy/accounts are unchanged. Its package
and running server pins supersede the active build selections in historical
entries below. [Current recovery/deployment evidence](M4-POLICY-PUBLICATION.md).
Intermittent lab observation continues; M4 and business pilot entry remain open.


20 November maintenance update: explicit Linux audit-capacity archival now passes
native failure/process-exit/ENOSPC tests and a separate business-copy restart.
The maintenance CLI is installed; the active reference package and journal are
unchanged. External archives/receiver backups remain separate recovery coverage.
[Qualified scope and remaining gates](M4-AUDIT-ARCHIVE.md). Pilot entry remains open.


20 November update: the corrective candidate is now deployed to the owned lab.
Its package SHA-256 is `af8a8ad616253da8054b4e6b6932e487bc2394267e276aa185ca4f2d0174e458`;
the running server SHA-256 is `51c3b7682cd1c4039767152b01bf8a7cae84731faa5a70ddd2109c9ac1fc9d77`.
Policy revision 2 and account bytes are unchanged. Fresh monitoring and external
heartbeat checks pass. [Upgrade, rollback and exact qualification](M4-CORRECTIVE-DEPLOYMENT.md).
This supersedes the active build selection below; the 19 November observations
remain historical evidence. M4 and business pilot entry remain open.


Updated 19 November 2026. M4 remains open and business pilot entry remains
blocked. Development and intermittent local observation can continue. The
maintainer's current availability is intermittent desktop uptime. This replaces
the earlier continuous-availability assumption in the 16 November draft.

## Reviewed deployment and evidence

The reference runs Jiro, Dolibarr, PrestaShop and Keycloak on the existing
Ubuntu VM with one vCPU and four GiB RAM. Management and provider endpoints use
named local HTTPS origins and a private CA. Lab automation has a protected test
factor. A separate maintainer administrator now uses Google Authenticator and
has completed supplied-credential recovery and replacement-factor sign-in.
The active restored state preserves
the rotated signing key, current application grants and revoked automation token.

At the 19 November review, the selected retention-index package SHA-256 was
`29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9`.
The server SHA-256 at that review was
`20641e4d1f917aed34d0bd69eadbf07c1c82c6c883c0821284855c5b0c0320fb`.
Policy revision 2 has SHA-256
`350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94`.

Read-only checks find healthy collection, both watchdogs, empty alert outboxes
and successful integrity checks on all three monitoring databases. The 17 November captured
window contains 334 samples across approximately 5.6 hours, including 18
unhealthy samples. Qualification maintenance remains recorded. Its largest sampling gap is
63.1 seconds. These observations cover this window only. Earlier windows retain
the desktop shutdown gap and recovery drills.

Private evidence is indexed by SHA-256 in
`artifacts/pilot-entry-review-20261117/review.json`. It includes the live
checkpoint, bounded observation summary and prior qualification checkpoints.
The review is a gap assessment. Deployment-bound operator review records and a
successful live entry preflight remain outstanding.

The 19 November refresh hashes 13 newer evidence files under
`artifacts/pilot-entry-review-20261119/review.json` and rechecks all 17 fresh-OS
evidence hashes. Its live checkpoint passes integrity and delivery checks. The
retained local observation contains 867 samples and 30 unhealthy samples,
including maintenance and recovery drills; the largest start gap is 132,630.1
seconds. This is intermittent lab evidence, not a continuous business window.
Backup supplement delivery/readback, actual Windows restart/logon, physical
Ethernet recovery with confirmed external alerts, two virtual-cable repeats and
a controlled NAT-backend reattachment pass. The original intermittent host
failure remains unresolved and unaccepted for business entry.

## Eight entry gates

| Gate | Evidence now available | Remaining evidence or decision |
| --- | --- | --- |
| Host stability | Persistent sampling, cold-start workaround, actual Windows restart/logon recovery and physical Ethernet recovery automated checks | Resolve or avoid the retained VirtualBox firmware/intermittent virtual-uplink failure on the selected host. Physical Ethernet DOWN/UP receipt is maintainer-confirmed. Review the interactive-logon dependency. Select continuous hosting before business entry. |
| Capacity | Exact-package 76-minute joint/shared-source run passes in a four-CPU/four-GiB allocation with a 250% gateway CPU quota | Select the intended workload, allocation and limits. Qualify responsiveness, large uploads, shared-NAT abuse, exact event accounting, storage growth and headroom on that profile. The current one-vCPU reference has functional evidence. |
| TLS and identity | Named private-CA HTTPS, wrong-name rejection, Keycloak outage/recovery, signing-key rotation and current identity restore | Confirm the intended deployment names, trust distribution, issuer and role mappings. Rebind evidence to the selected deployment. A public CA or different provider is required only if that deployment chooses it. |
| Administrator recovery | Enforced MFA, phone enrollment, supplied-credential recovery, revoked session and replacement-factor sign-in pass. Native restored account bytes and human phone sign-in pass on a fresh Ubuntu guest | Review the selected deployment's recovery custody and authorized procedure. |
| Business recovery | Clean-volume recovery and the current business/phone-state restore pass on a new Ubuntu OS, including empty-daemon image import, database/volume comparisons and post-reboot browser checks | Encrypted startup repair supplement upload, downloaded-file hashes and restore verification pass. Review deployment recovery objectives, backup cadence, retention and operational ownership. Physical-host qualification belongs to the selected deployment. |
| Operator alerts | Actual local fault/recovery and watchdog alerts delivered to Telegram, with maintainer receipt confirmed | Retain the receipt evidence and create the selected-deployment review record. Repeat delivery checks after route or deployment changes. |
| Off-host supervision | External Healthchecks missing-heartbeat DOWN/UP drill with maintainer-confirmed Telegram receipt | Bind the external check and its separate service dependency to the selected deployment. Physical Windows restart/logon and Ethernet recovery automated evidence pass. Maintainer confirms both external DOWN/UP messages for this physical-network drill. The local watchdogs and external heartbeat service have distinct roles. |
| Independent review | Existing security contract and reviewer handoff | Appoint an independent reviewer, supply the exact candidate source/build scope, record findings and resolve blockers. Name ownership for maintaining downstream engine patches. Automated verification supports this work. |

Supporting evidence is in [management recovery](M4-MANAGEMENT-RECOVERY.md),
[identity recovery](M4-REFERENCE-IDENTITY-RECOVERY.md),
[identity lifecycle](M4-IDENTITY-LIFECYCLE.md),
[coordinated restore](M4-COORDINATED-RESTORE.md),
[capacity qualification](M4-FLUSH-AND-RETENTION.md),
[persistent observation](M4-LOCAL-OBSERVATION.md) and
[independent review preparation](INDEPENDENT-SECURITY-REVIEW.md).

## Operator input

The maintainer selected Google Authenticator and Google Drive. Phone enrollment,
fresh sign-in, supplied-credential recovery and replacement enrollment pass.
Independent custody is attested by the maintainer and the recovery credential
exercise. The private Drive kit contains an encrypted business baseline,
post-phone Jiro state and the exact qualified Linux runtime package. All
ciphertext and recovery-kit downloads match their expected bytes. Quota uses
the 19 November Drive UI observation of 115.84 GB used out of 200 GB.

[Qualification and remaining restore work](M4-ENCRYPTED-BACKUP-AND-HUMAN-MFA.md).

A reviewer and continuously available host can be selected later. Until then,
record their gates as open and continue bounded engineering qualification.
Business DNS, trust and identity choices belong to the selected deployment.
The named private-CA/Keycloak reference can continue serving local qualification.

## Disk budget and next work

At the initial gap review Windows had approximately 7.7 GiB free and the guest 6.8 GiB.
The evidence database occupies 360 KiB. Its configured cap is 512 MiB and each
alert outbox is capped at 32 MiB. Caps bound these stores, while application
volumes, VM disk growth, backups and other desktop workloads still need a
combined budget. An empty outbox means no pending delivery records.

The clean-destination follow-up reuses cached images and streams the large
volume archive into new volumes. VM discard and retirement of the archived
oldest cohort reclaim storage. The immediate previous working cohort is retained
as the stopped rollback target. Final free space is approximately 12.3 GiB on
Windows and 6.1 GiB in the guest. Fresh-host recovery planning must account for
OS disks, expanded images/volumes and staging space.

Clean-destination recovery and retrieved-key/restored-phone checks now pass.
[The qualification](M4-CLEAN-DESTINATION-RECOVERY.md) records its existing-VM
scope and reclaimed space. Next, qualify a fresh OS/host with a checked storage
budget. Schedule physical host recovery when the maintainer can log back in.
Run selected-profile qualification after choosing its resource budget.

After the eight entry reviews pass, run the bounded live preflight and start a
new business window. Thirty consecutive reviewed business-pilot days and the
exit review follow entry. Intermittent lab days retain their lab scope. Personal
manual testing remains deferred as requested.

The 19 November fresh-OS repetition retains the failed first storage/controller
attempt and its correction. The full retry stays above a measured 15.3 GiB host
reserve. A provider relay address repair passes an actual restored-OS reboot.
Human phone verification and disposal of the test VM pass. Approximately 31.7 GiB is free on Windows. Off-PC delivery and downloaded-file restore verification of the encrypted
startup repair supplement pass. The aborted-guest startup fix passes tests.
The virtual-uplink recovery drill failed and is retained. Actual Windows restart
and interactive-logon verification now pass in 340 seconds from boot. [PC recovery gates](M4-PC-RECOVERY.md).
[Fresh-OS recovery follow-up](M4-FRESH-OS-PHONE-RECOVERY.md).

Two subsequent instrumented virtual-uplink cycles recover without intervention
or a reboot. The original failure remains an unresolved deployment risk.
Physical Ethernet outage/recovery passes automated checks after the operator
disconnected the adapter. The maintainer confirms external DOWN/UP receipt. [Network recovery evidence and scope](M4-NETWORK-RECOVERY.md).

The controlled NAT-backend reattachment passes without a guest reboot. This
qualifies the recovery mechanism under a controlled detach and does not close
the original failure. Next prepare the deployment operator review and qualify
the current candidate against a selected workload/resource profile. Host
availability and independent review remain explicit business-entry gates.

## Prepared operator records and selected-profile screen

Eight evidence-backed draft records are now prepared under
artifacts/operator-review-20261119. The one-vCPU reference subject is pinned to
its package, server, policy, HTTPS origins and hashed operator alert destinations.
All records retain lab scope, missing observations and blocking findings. No
maintainer or independent approval is asserted; the existing preflight correctly
rejects them. The live lab collector is unchanged.

The temporary four-vCPU screen completes its three phases with checksum uploads
and exact final event delivery, but fails navigation, sampling coverage and
acknowledgement requirements. A prior attempt also exposed harness byte/text,
queue accounting and startup-budget errors; all captures remain retained. The
reference returns to one vCPU and is healthy at the 20 November read-only check.
[Measured profile limits and next diagnostics](M4-REFERENCE-PROFILE.md).

The 20 November scheduling diagnostic separates the recorder from the generator.
Its untraced multicore control fails during guest-kernel warmup, so the selected
VirtualBox/NEM path is excluded from further capacity claims until requalified.
The single-CPU reference is recovered, with stale-boot health reporting fixed.
[Evidence and next stable-platform replay](M4-SCHEDULING-ACK-DIAGNOSTICS.md).

The subsequent bounded WSL2 browser replay passes all five sixty-second phases,
including shared-source abuse, and independently reconciles 1,051 occurrences.
It meets the separate two-second navigation assessment, but uses HTTP fixture
proxies rather than the recovered HTTPS/Keycloak deployment. It does not clear
that deployment's acknowledgement finding or authorize pilot entry. Next run
longer WSL2 adverse phases before qualifying that deployment on a stable path.
[Bounded replay evidence and limits](M4-WSL2-REPLAY.md).

The subsequent 21-minute WSL2 endurance sequence passes independent checks,
including five-minute shared-source abuse, 178 verified uploads and exact
receipt of 5,918 security-event occurrences. It also meets the separate
two-second navigation target. This HTTP fixture profile does not resolve the
recovered HTTPS/Keycloak deployment's original acknowledgement finding or
replace the deployment, independent-review and availability gates.
[Endurance evidence and next deployment replay](M4-WSL2-ENDURANCE.md).

The owned WSL2 HTTPS/identity replica now passes restore, verified TLS, scoped
SSO and revocation preparation checks with current account/MFA state. Event
stores remain the verified cold baseline. This is preparation, not a capacity
or new human phone verification result. The original acknowledgement finding
remains open. Cgroup-aware accounting is required before the HTTPS replay.
[Prepared subject and scope](M4-WSL2-HTTPS-PREPARATION.md).

The submitted core review adds confirmed audit-exhaustion, authentication
isolation, buffer-feasibility and publication-durability findings to the M4
corrective work. The first source batch fixes reproduced environment-proxy and
application-share defects. It does not qualify a new deployed executable.
Resource-aware upgrade rehearsal and the remaining core findings precede pilot
entry. [Pinned disposition and corrective sequence](M4-CORE-REVIEW.md).

The S3 source correction passes cross-account, same-peer and verified-bootstrap
recovery throttle checks. S2 is now reproduced at the actual journal capacity:
login and writes fail closed, authenticated diagnosis and traffic remain usable.
This gate requires bounded audit admission/capacity recovery before pilot entry.
[Availability evidence and required semantics](M4-ADMIN-AVAILABILITY.md).

Untrusted audit-filling now has a tested source mitigation: rate admission,
reserved outcomes, recovery headroom and a capacity health warning. Real
near-limit reopen and audited recovery succeed. Trusted-capacity archival,
warning/recipient qualification and a new deployed candidate remain gates.
[Audit mitigation and remaining lifecycle scope](M4-AUDIT-ADMISSION.md).
