# M4 pilot-entry review

Reviewed 17 November 2026. M4 remains open and business pilot entry remains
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

The selected retention-index package SHA-256 is
`29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9`.
The live server SHA-256 is
`20641e4d1f917aed34d0bd69eadbf07c1c82c6c883c0821284855c5b0c0320fb`.
Policy revision 2 has SHA-256
`350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94`.

Read-only checks find healthy collection, both watchdogs, empty alert outboxes
and successful integrity checks on all three monitoring databases. The captured
window contains 334 samples across approximately 5.6 hours, including 18
unhealthy samples. Qualification maintenance remains recorded. Its largest sampling gap is
63.1 seconds. These observations cover this window only. Earlier windows retain
the desktop shutdown gap and recovery drills.

Private evidence is indexed by SHA-256 in
`artifacts/pilot-entry-review-20261117/review.json`. It includes the live
checkpoint, bounded observation summary and prior qualification checkpoints.
The review is a gap assessment. Deployment-bound operator review records and a
successful live entry preflight remain outstanding.

## Eight entry gates

| Gate | Evidence now available | Remaining evidence or decision |
| --- | --- | --- |
| Host stability | Persistent sampling, cold-start workaround and external missing-heartbeat recovery drill | Resolve or avoid the retained VirtualBox firmware failure on the selected host. Qualify physical Windows shutdown/start, network recovery and logon dependency. Select continuous hosting before business entry. |
| Capacity | Exact-package 76-minute joint/shared-source run passes in a four-CPU/four-GiB allocation with a 250% gateway CPU quota | Select the intended workload, allocation and limits. Qualify responsiveness, large uploads, shared-NAT abuse, exact event accounting, storage growth and headroom on that profile. The current one-vCPU reference has functional evidence. |
| TLS and identity | Named private-CA HTTPS, wrong-name rejection, Keycloak outage/recovery, signing-key rotation and current identity restore | Confirm the intended deployment names, trust distribution, issuer and role mappings. Rebind evidence to the selected deployment. A public CA or different provider is required only if that deployment chooses it. |
| Administrator recovery | Enforced MFA, phone enrollment, supplied-credential recovery, revoked session and replacement-factor sign-in pass. Native restored account bytes match | Review the selected deployment's recovery custody and authorized procedure. Qualify the newest phone state on a clean destination. |
| Business recovery | Earlier fresh-OS business restore and current same-host native recovery pass. The encrypted Drive business baseline, post-phone supplement and exact runtime package pass download verification | Restore the baseline plus newest identity state on a clean destination. Review recovery objectives, key retrieval from independent custody, backup cadence and retention. |
| Operator alerts | Actual local fault/recovery and watchdog alerts delivered to Telegram, with maintainer receipt confirmed | Retain the receipt evidence and create the selected-deployment review record. Repeat delivery checks after route or deployment changes. |
| Off-host supervision | External Healthchecks missing-heartbeat DOWN/UP drill with maintainer-confirmed Telegram receipt | Bind the external check and its separate service dependency to the selected deployment. Include physical host/network recovery evidence. The local watchdogs and external heartbeat service have distinct roles. |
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
the maintainer-reported 5.21 GB used out of 400 GB.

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

The encrypted-backup follow-up reuses the existing application volumes. It
captures a small native Jiro supplement and reclaims the temporary 1.44-GB
base ciphertext after complete Drive readback verification. Final free space
is approximately 7.5 GiB on Windows and
6.7 GiB in the guest. Existing local cold checkpoints
remain preserved. Recovery planning must account for expanded images, volumes,
VM disks and decrypted staging space.

Next, prepare the clean-destination combined recovery plan and checked storage
budget. Retrieve the key from independent custody during that exercise and
qualify the restored phone account. Schedule physical host recovery when the
maintainer can log back in. Run selected-profile qualification after choosing
its resource budget.

After the eight entry reviews pass, run the bounded live preflight and start a
new business window. Thirty consecutive reviewed business-pilot days and the
exit review follow entry. Intermittent lab days retain their lab scope. Personal
manual testing remains deferred as requested.
