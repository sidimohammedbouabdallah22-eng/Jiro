# Audit capacity recovery qualification

20 November 2026. Explicit Linux archive/recovery maintenance is implemented and
qualified. The running reference gateway remains the corrective build; the new
maintenance CLI is installed separately. M4 and business pilot entry remain open.

## Change

`audit-archive` retains the complete old journal, replays those exact bytes for a
fresh full receiver acknowledgement, publishes a private verified archive and
atomically replaces the active journal with a synchronized linked successor.
It holds stable policy/audit leases, preserves journal ownership and existing
export binding, and never restores policy/accounts or deletes history. Structured
uncertain-publication errors require retrying the same archive destination.
Retries verify the active chain and exact successor seed and preserve new suffix
records. `audit-archive-verify` checks retained bundle integrity and identity.
[Operator procedure and backup coverage](AUDIT-ARCHIVE.md).

## Evidence

The full Windows Go suite passes after the final ownership fix. Windows logical
archive tests use private I/O seams; the public rotation command refuses Windows
before filesystem mutation. Native Linux qualification records 39 passing tests
and subtests, with no skips. It includes real CLI execution, directory fsync,
receiver outages/incomplete acknowledgements, bound-destination preservation,
multiple generations, corrupt/stale/foreign archives, cancellation, and process
exit at four publication boundaries. Injected visible-rename and directory-sync
errors are reported as uncertain; retry preserves newly appended revocations.
The native 4 KiB tmpfs out-of-space test leaves the original active journal intact.

A canonical 33,554,016-byte journal with 49,800 records warns and refuses a new
privileged intent. Archive replay obtains exactly 49,800 receiver receipts.
Capacity recovery preserves account/policy bytes, required administrator MFA,
accepted-code watermark, a disabled account and revoked token. Retained replay
is deduplicated. Active backup/restore preserves its predecessor anchor, while
the complete old archive remains separately verifiable. The currently deployed
server also passes executable upgrade rehearsal on the linked state.

An independent restored copy of the current business baseline uses the existing
Dolibarr, PrestaShop and Keycloak cohort in the owned WSL2 lab. Only that copy's
journal is archived to a dedicated synthetic receiver. After restart, verified
HTTPS, wrong-host/untrusted-CA rejection, required MFA policy, scoped assured SSO,
revoked-token rejection and both business canaries pass. Accounts/policy remain
unchanged, the new coordinated checkpoint verifies, and the current server's
resource-aware upgrade rehearsal preserves linked state. Original fixture state
hashes are unchanged. No new human phone-factor sign-in is claimed. The lab's
original configuration is restored and its cohort is stopped.

The first business attempt exposed a real root-maintenance ownership issue:
new policy/audit lock files on a fresh restore belonged to root and prevented
service restart. The correction creates new leases with the corresponding state
owner and mode 0600. Existing lease inode/owner are retained. A native regression
uses a different UID/GID and a readable policy; the repeated business restart
passes. Failed-attempt evidence is retained. The running reference was unaffected.

## Reference installation and limits

Qualified Linux CLI SHA-256:
`cbcaa179a033d87582a368772de027e6cd94e704ed5486fbc3b58b2866da9a58`.
It is installed at
`/var/lib/owaf-joint-066eb686/m4-audit-archive-20261120/waf-admin` on the reference VM.
Its help command succeeds; the running gateway remains
`51c3b7682cd1c4039767152b01bf8a7cae84731faa5a70ddd2109c9ac1fc9d77`.
Reference policy, account and audit bytes are unchanged; its journal is not
rotated. Monitoring/watchdogs and external heartbeat remain healthy.

Restricted evidence is under `artifacts/m4-audit-archive-20261120`, including
final Go results, native tests, the initial restart failure, successful business
rehearsal, receiver-bound archive manifests and reference CLI installation.
Native binaries were built from the reviewed working tree; input file hashes
bind that tree to the source commit recorded in the evidence manifest.

Archives and the independent receiver require their own encrypted retained
backups; ordinary WAF backup includes only the active journal and its anchor.
No automatic pruning or archive restoration of credentials is introduced.
Independent production receiver deployment/retention and physical power-loss
qualification are not established by these local/process-exit tests. Earlier
capacity/endurance evidence is not renewed. The new runbook is included by the
Linux package builder, but this step does not deploy a new gateway package.

## Final monitoring check

One final status sample briefly failed the alerts-freshness check; the following
poll recovered with empty alert/supervisor outboxes and no new alert events.
A deterministic concurrent-writer test independently reproduces a status-reader
race: it compared timestamps fetched after systemctl/database work against a clock
captured before that work. The corrected reader compares against the time after
all reads, preserving true future-timestamp and previous-boot rejection. The
before-fix failure is retained. Five guest-reader and nineteen host-monitor tests
pass; the five reader tests also pass natively on the reference. The reader is
atomically deployed and reports healthy services, samples and watchdogs. This
proves the race and its correction, not the exact cause of the historical sample.

Next address C7: policy/history publication must distinguish a failed rename
from a visible rename whose parent-directory sync failed, then prove restart,
backup and retry behavior at those boundaries before the HTTPS capacity replay.
