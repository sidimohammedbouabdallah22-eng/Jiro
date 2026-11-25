# Current source and qualification ledger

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


24 November 2026, history verification contention qualified and deployed.
Full ancestry verification streams metadata/selected policy outside the mutation
mutex, with one concurrent scan and a captured-runtime recheck before rollback.
Deterministic interleavings preserve concurrent updates; corruption, bounds and
publication uncertainty remain checked. In the Linux synthetic 1,000-revision
benchmark, peak RSS falls from 87.2 to 23.8 MiB and allocation about 19%, while full
scan latency rises about 12%. This is a memory/contention trade-off, not a speedup.
Windows/native suites, upgrade and business/rollback checks pass. Reference policy
and accounts are unchanged; history API, export and monitoring are healthy.
Next add cgroup-aware accounting and the original HTTPS capacity replay, including
full-history CPU competition. M4 and business pilot entry remain open.
[Measurements, integrity contract and remaining work](M4-HISTORY-VERIFICATION.md).


24 November 2026, post-shutdown recovery and C7 publication correction qualified.
Native startup recovered the aborted reference VM. Applications, verified HTTPS,
SSO/revocation, monitoring and queued-alert delivery recover; the roughly 50-hour
observation gap remains explicit. The new candidate syncs snapshot/history and
active-policy directory entries, exposes visible-but-uncertain publication as
restart-required, retains inspection and fences further policy/history operations.
Windows/native Linux fault and process-exit tests, cold recovery/backup/restore,
resource-aware upgrade and business-protocol/rollback checks pass. The qualified
candidate is deployed with unchanged policy/accounts and healthy export/monitoring.
M4 stays open. Next measure history verification cost, then resume the original
HTTPS capacity replay with cgroup-aware accounting.
[Recovery, exact candidate, evidence and limits](M4-POLICY-PUBLICATION.md).


20 November 2026, explicit audit capacity maintenance qualified.
The Linux archive command preserves complete source bytes, obtains fresh full
receiver acknowledgements and publishes a linked successor with explicit uncertain
publication/retry handling. A 49,800-record full-journal test preserves MFA,
revocations, disabled accounts and the accepted-code watermark. Thirty-nine native
Linux tests/subtests pass, including real ENOSPC, ownership and process-exit cases.
A separate restored business copy passes restart, HTTPS/SSO/canary and linked-state
backup/upgrade checks. Fixed root-created lease ownership found during rehearsal.
The qualified CLI is installed on the reference; its gateway and journal remain
unchanged and monitoring is healthy. A reproduced concurrent timestamp-read race
in the status reader is fixed and tested without weakening future/boot guards.
No pruning or pilot promotion is introduced.
Next resolve C7 policy/history publication durability. M4 remains open.
[Procedure, evidence and limits](M4-AUDIT-ARCHIVE.md).


20 November 2026, corrective Linux candidate deployed to the reference lab.
Full Windows Go tests and native Linux audit, affected gateway and recovery tests
pass. Resource-aware upgrade rehearsal, HTTPS/scoped SSO, revoked-token rejection
and old-binary rollback pass on the isolated replica. A fresh coordinated checkpoint
and the actual deployment's limits qualify the reference upgrade. The running
executable matches the candidate; policy/accounts are unchanged, event export is
drained and a fresh monitoring sample plus external heartbeat are healthy. The
replica is stopped. This lab deployment does not renew prior capacity evidence or
close M4. Next qualify trusted audit-capacity maintenance/archive recovery, then
resolve publication durability and resume the HTTPS capacity replay.
[Exact package, deployment and remaining gates](M4-CORRECTIVE-DEPLOYMENT.md).


20 November 2026, untrusted audit filling mitigated in source.
Denials and new public authentication intents have bounded audit admission;
admitted outcomes reserve bytes and untrusted work cannot spend one MiB of
recovery headroom. A 500-request flood, real near-limit reopen, viewer-role
bypass check and audited recovery change pass. An 80-percent capacity warning
is visible while traffic remains ready. No records are deleted and no durable
intent requirement is bypassed. Full Go tests pass on Windows. Trusted journal
capacity and archive lifecycle remain open. Next qualify maintenance handling
and its archive/recovery guarantees before candidate deployment. M4 stays open.
[Bounded audit admission and remaining gate](M4-AUDIT-ADMISSION.md).

20 November 2026, administrator throttle isolation corrected in source.
HTTP regressions reproduce the prior ten-failure cross-account/bootstrap lockout
and pass with bounded per-account/per-peer budgets and a higher process ceiling.
Verified bootstrap login retains audit requirements. A valid near-full 32-MiB
journal reproduces audit exhaustion; login and writes fail while authenticated
inspection and application traffic continue. That S2 capacity gate remains open.
The full Go suite passes on Windows. Next implement bounded audit admission and
capacity recovery with retained audit/export guarantees. No new package is
deployed; M4 and pilot entry remain open.
[Isolation results and open audit gate](M4-ADMIN-AVAILABILITY.md).

20 November 2026, pinned core-review corrective phase begins at 1804559.
Regression cases reproduce unintended environment-proxy routing and accepted
application envelopes that cannot fit their buffer shares. Source fixes make
single-upstream routing direct and reject impossible schema-2 envelopes before
compilation/activation, with an actionable buffer-budget remedy. Existing
oversized configurations now require adjustment before startup. Audit
exhaustion, global authentication throttling and publication durability remain
open. The original live package and deployment evidence are not promoted by
these source changes. Next reproduce audit exhaustion and throttle isolation
before designing their fixes; resume deployment replay after corrective checks.
[Findings, reproduced regressions and remaining gates](M4-CORE-REVIEW.md).

20 November 2026, HTTPS/identity replay replica prepared in owned WSL2.
The cold baseline and current authorization overlay restore successfully; all
three current application/identity database snapshots roundtrip byte-for-byte.
Verified HTTPS, business canaries, required administrator MFA, scoped SSO,
revoked-token rejection and negative TLS checks pass. Signing keys match the
source, and current human MFA state is preserved without a new phone sign-in.
Fixed replay lifecycle issues include idle shutdown, regenerated loopback names
and Keycloak readiness ordering. Twelve guard tests pass. The lab is stopped;
about 22 GiB remains free. Event stores retain the verified cold baseline.
Next add cgroup-aware accounting before the original HTTPS capacity replay.
The acknowledgement finding, deployment capacity gate and M4 remain open.
[Prepared subject and remaining capacity gate](M4-WSL2-HTTPS-PREPARATION.md).

20 November 2026, five-minute WSL2 adverse phases pass independent verification.
The 21-minute sequence verifies 19,379 requests, 336 browser sessions, 178 uploads
and exact delivery of 5,918 security-event occurrences. All phases also meet
the separate two-second navigation target. No ingest timeouts, event drops,
failed writes, write retries or export failures occur. The maximum complete
write-attempt duration is 1.913 seconds; its cause remains unestablished.
The owned lab is stopped and about 27.3 GiB remains free. This qualifies the
HTTP business-fixture endurance profile, not the recovered HTTPS/Keycloak
deployment. Next prepare a disk-budgeted restore/replay of that deployment on
a stable execution path. Its acknowledgement finding and M4 remain open.
[Endurance results and scope](M4-WSL2-ENDURANCE.md).

20 November 2026, bounded WSL2 replay passes all five browser/abuse phases.
The independent checker verifies 4,267 requests, 80 sessions, 50 checksum-verified
700-KiB uploads and exact delivery of 1,051 security-event occurrences. No ingest
timeouts, drops, write failures or export failures are recorded. All phase
navigation p95 values also meet the separate two-second target. Cleanup and
owned lab shutdown pass; approximately 28 GiB remains free. This HTTP fixture
screen does not close the recovered HTTPS/Keycloak profile or the original
uncertain acknowledgement. Next run five-minute adverse phases on WSL2, then
qualify the HTTPS/identity deployment on a stable path. M4 remains open.
[Replay results and scope](M4-WSL2-REPLAY.md).

20 November 2026, scheduling diagnostics and boot-freshness health fix.
Resource sampling is separated from the generator and worker pools are isolated.
A partial traced run has no acknowledgement timeout, but its untraced control
hits a guest RCU/timer stall before load on the four-vCPU VirtualBox/NEM path.
That control is rejected. The one-vCPU reference is recovered and healthy.
A deployed health-helper fix prevents prior-boot observations from announcing
recovery. Capacity and the original acknowledgement issue remain open.
Next prepare a disk-budgeted replay in the isolated WSL2 capacity lab.
[Diagnostic evidence and disposition](M4-SCHEDULING-ACK-DIAGNOSTICS.md).

20 November 2026, operator-review drafts and recovered-reference capacity screen.
Eight concrete lab review records are prepared and the offline preflight rejects
pilot authorization. Fresh console/application TLS checks pass. The temporary
four-vCPU/four-GiB screen verifies and deletes ten 700-KiB uploads and reconciles
all 130 security-event occurrences. It remains failed: navigation exceeds the
two-second target, resource sampling coverage is incomplete, and one event
acknowledgement times out despite eventual exact delivery. The one-vCPU reference
is restored and healthy. The earlier four-CPU endurance result was on WSL2.
Next isolate generator/sampler scheduling and acknowledgement latency before
longer endurance. M4 and business-pilot entry remain open.
[Profile evidence and review scope](M4-REFERENCE-PROFILE.md).

19 November 2026, fresh-OS recovery and human phone verification complete.
The new Ubuntu guest passes 19 recovery checks, both browser phases, restored
OS reboot and the maintainer's existing phone MFA sign-in. Windows and Ubuntu
evidence checks pass. The repaired identity relay follows a changed Docker
address after reboot. The disposable VM is retired and approximately 31.7 GiB
is free on Windows. This uses the same physical PC. Next deliver the encrypted
startup repair supplement off-PC, then qualify PC/network/logon recovery.
M4 is open.
[Fresh-OS proof and remaining work](M4-FRESH-OS-PHONE-RECOVERY.md).

17 November 2026, clean-destination business and phone-state recovery. Three
databases and both ERP volume inventories match the baseline. The post-phone
native state, two browser phases, scoped SSO, service restart, retrieved backup
key and human phone sign-in pass. New volumes and networks run in the existing
VM. Discard/streaming fixes and archived-cohort retirement keep storage bounded.
Next is fresh-OS/host recovery qualification. M4 remains open.
[Recovery proof and remaining gates](M4-CLEAN-DESTINATION-RECOVERY.md).

17 November 2026, encrypted off-PC recovery and human MFA. The maintainer
completes phone enrollment, supplied-credential recovery, session revocation and
replacement-factor sign-in. Eighteen encrypted business-checkpoint parts, the
recovery kit and a later native Jiro checkpoint pass Drive readback verification.
The later checkpoint preserves the new phone account without copying application
volumes. Next is the clean-destination combined restore plan and storage budget.
M4 remains open.
[Qualification and remaining work](M4-ENCRYPTED-BACKUP-AND-HUMAN-MFA.md).

17 November 2026, updated pilot-entry review. Current same-host recovery,
rotated-key authorization state and confirmed local/external Telegram delivery
are recorded. The desktop remains an intermittent lab host. Eight entry gates
now distinguish completed reference checks from deployment-specific evidence.
Next is a measured storage/recovery-space budget and clean-destination recovery
plan, with human factor and backup-custody choices requested. M4 remains open.
[Current gates and next steps](M4-PILOT-ENTRY-REVIEW.md).

17 November 2026, coordinated cold restore of the current business reference.
Jiro, Keycloak and both applications restore into separate state and data
volumes with the rotated signing key and current authorization. Seventeen checks
and two browser phases pass, including durable token revocation and bootstrap
rotation. The full 97-member checkpoint is verified in restricted local storage.
The next step is an updated pilot-entry review. M4 remains open.
[Recovery evidence and remaining gates](M4-COORDINATED-RESTORE.md).

17 November 2026, signing-key rotation and account revocation on the persistent
business deployment. Twenty-six lifecycle checks, three browser phases and two
independently verified token signatures pass. Local revocation survives restart,
provider disablement blocks new login and expiry bounds the retained session.
The rotated key persists and previous verification material remains for rollover.
Next is coordinated recovery with the current keys and authorization state.
[Lifecycle evidence and remaining M4 gates](M4-IDENTITY-LIFECYCLE.md).

17 November 2026, identity recovery on the persistent ERP/storefront reference.
Real Keycloak SSO, provider outage, local MFA recovery, database replay and
replacement TLS/client-credential assets pass with four browser phases. The
observer now includes provider discovery checks and preserves the previous
window with its recorded availability gap. M4 remains open. Provider key rotation
and account revocation on this deployment are next.
[Qualification and remaining gates](M4-REFERENCE-IDENTITY-RECOVERY.md).

16 November 2026, HTTPS management and enforced administrator MFA. The
ERP/storefront reference passes factor loss/re-enrollment, password and recovery
credential rotation, restored-state activation and management certificate
recovery. Two real browser phases and separate Windows/Linux capture verification
pass. Identity-provider recovery and human factor custody remain entry work.
[Qualification and remaining M4 gates](M4-MANAGEMENT-RECOVERY.md).

16 November 2026, local storage and recovery review. The reference gateway
passes packaged hardening checks and all four business containers have rotating
logs. Saved-state startup now uses a tested clean shutdown/cold-start workaround.
Two firmware reboot failures remain retained. Deployment authentication,
selected-profile qualification and independent review remain open.
[Evidence and next work](M4-LOCAL-STORAGE-RECOVERY.md).

16 November 2026, persistent local reference observation. The restored ERP and
storefront now have one-minute evidence, Telegram delivery and independent
watchdog timers. A Windows logon task runs a health-gated external heartbeat.
The local scope is one-vCPU functional observation. Business-pilot entry and
independent review remain open. [Operation and qualification](M4-LOCAL-OBSERVATION.md).

16 November 2026, Telegram route enrollment. The watchdog and supervisor now
support direct Telegram delivery through their existing durable outboxes.
A dedicated bot is enrolled in the maintainer's private chat. A harmless setup
notification receives a verified API acknowledgement and human receipt
confirmation, with an empty test outbox. Credentials and recipient identifiers
are retained in restricted local configuration. Windows and native Linux
monitoring suites pass 51 tests each. Telegram retries can repeat an accepted
message after an ambiguous network failure, carrying the same event ID.
Persistent deployment, off-PC availability monitoring and the remaining pilot
entry reviews are pending. [Integration and operating contract](TELEGRAM-ALERTS.md).


16 November 2026, disk-constrained monitoring qualification. Two watchdog
defects are corrected. A healthy sample committed during observation can no
longer produce a false time-invalid incident, and a failed first initialization
leaves a retryable state path. Four real disk-full/recovery cases pass inside
a sixteen-MiB tmpfs, with six retained databases and all six receiver records
independently verified. The updated companion tools also pass the complete
15-case deployed alert/watchdog rehearsal on the endurance-tested package.
Windows focused tests and native Linux pilot tests pass. Actual deployment,
recipient receipt, independent review and the 30-day business pilot remain open.
[Evidence, storage footprint and scope](M4-MONITOR-STORAGE.md).


16 November 2026, retention-index recovery repeat. Exact package `29a27ddc...`
passes coordinated source recovery, fresh Ubuntu business recovery, named
private-CA TLS and real Keycloak/browser recovery, plus alert/watchdog fault
drills. Fresh recovery preserves all 622 checkpoint files and verifies
4 new uploads across both business applications. Identity recovery reconciles
4 security events and 107 audit records. The alert verifier accepts
15 deployed cases. Recovery tooling now handles the larger lab volume with
bounded compressed captures, and VM preparation verifies SSH across a reboot.
Next qualify the actual business host's storage/capacity, trust and identity
configuration, recipient delivery and independent supervision. Security review
and the reviewed 30-day business pilot remain open.
[Qualification and retained failures](M4-RETENTION-DEPLOYMENT.md).


## Current M4 gate summary

Qualification target: retention-index candidate package `29a27ddc...`; selected historical
reference remains `d8414dc6...`. Neither is a production-readiness certificate.

| Gate | Current status |
|---|---|
| Windows/Linux unit tests, vet and full CRS | Both pass; 5,193 CRS cases each with no exclusions; six packaged Linux startup/shutdown checks pass |
| Exact previous/new upgrade, rollback and interrupted-write recovery | Retention-index package passes one combined functional VM rehearsal against the exclusive-owner package, including replacement recovery and injector abandonment |
| Exact-package fresh-OS business recovery | Pass on one-vCPU/four-GiB clean Ubuntu VM, both business applications, 622 checkpoint files and four new exact uploads; functional scope |
| Short integrated I/O screen | Pass on retention-index candidate with 3,624 requests, 40 files and 1,037 occurrences. Storage/delivery error counters remain zero |
| Extended joint/shared-source endurance | Retention-index two-core profile fails upload latency. The 2.5-core short profile passes all budgets and accounting checks. Its 76-minute extended repeat passes all budgets, exact file/event accounting and delivery checks |
| Final deployment workload/limits, stable host and storage qualification | Open; lab results do not qualify a business host |
| Deployment TLS/identity/factor/business recovery and real alerts/off-host observer | Named private-CA/Keycloak recovery, encrypted off-PC backups, maintainer phone recovery and confirmed local/external alert drills pass in the reference. Fresh-OS/host recovery of the latest identity state and deployment-bound reviews remain open |
| Independent security/engine-patch review | Open |
| Thirty consecutive reviewed business-pilot days and exit review | Not started |

15 November 2026, flush follow-up. A covering index corrects retention-budget
read amplification. Windows/Linux regression, full CRS, exact-package recovery
and the short I/O screen pass. The full two-core run reconciles 68,797 requests,
618 files and 20,136 occurrences with zero ingestion errors. Its maximum
write/retry time is 2,928.576 ms and two export retries recover. CPU headroom
passes, but individual uploads exceed 10 seconds and shared-source upload p95
is 10,444.305 ms. The 2.5-core short screen then passes all budgets with exact
accounting for 6,339 requests and 66 files. The extended repeat also passes with 72,795 requests, 618 files, 24,090 occurrences, zero ingestion/delivery errors and a 1,810.265-ms maximum write/retry operation.
[Trace, comparison and acceptance details](M4-FLUSH-AND-RETENTION.md).

15 November 2026, extended follow-up: the identical exclusive-owner package
completes baseline/three 15-minute abuse phases/30-minute shared-source abuse.
Independent accounting reconciles 72,280 requests, 618 exact uploads and 23,587
event occurrences, with zero ingestion timeouts/drops/write/export failures.
Peak commit is 2,264.155 ms. The prior joint drain failure does not recur.
One shared-source CPU minute exceeds headroom. A short CPU-reservation screen
then passes, but its extended repeat fails joint drain with four ACK timeouts
and a 13.198-second commit. Closed-capture verification reconciles all 11,859
occurrences with zero observed loss. All 376 completed files verify. I/O
pressure overlaps the failure while CPU remains below budget. Full endurance
qualification remains open. Next investigate the slow flush path before a
further persistence correction and repeat.
[Acceptance details and remaining gate](M4-EXTENDED-ENDURANCE.md).

15 November 2026: exclusive ownership retains DELETE/EXTRA and existing
acknowledgement/resource budgets. Qualification exposes and corrects cancelled
rollback ownership, readiness-time SIGTERM handling, and a preexisting cold
journal surviving a no-op reopen. Strict backup/capture sidecar guards remain.
The new package passes Windows regression and a complete previous/new package
recovery rehearsal: three VM interruptions, replacement backup/restore, rollback
and five authentication proofs. Full native Linux regression/vet/CRS and the
four-phase short I/O screen also pass. Peak commit is 331.704 ms in that capture,
with empty outbox and exact sender/receiver accounting. This does not qualify
extended endurance. Long endurance and M4-IO-016 remain open.
[Candidate contracts and adverse evidence](M4-EXCLUSIVE-OWNERSHIP.md).

14 November 2026: bounded journal experiments retain EXTRA, connection safety,
page/queue limits and five-second ACKs. Six untraced profiles independently
reconcile 41,460 records; three smaller sync-count profiles also verify. Both
modes' Windows/Linux persistence suites pass. PERSIST shows about five syncs
per successful counted transaction, like DELETE, and leaves cold journal
sidecars. It is not adopted. A separate small DELETE/exclusive probe reduces
total sync calls from 55 to 47 and cleans its journal on close, but blocks
other SQLite connections. That is a compatibility-sensitive prototype lead,
not a WAF fix. The initial larger traced setup failure is retained. No WAF
runtime/package change or endurance closure. Next: validate single-owner
behavior against the actual pipeline and recovery contracts before a candidate.
[Experiment details and limits](M4-JOURNAL-EXPERIMENT.md).

## Historical qualification entries

14 November 2026: the exact previous/new package upgrade, backup-based
rollback, three journal-active VM interruptions and replacement-directory
recovery pass, including five authentication proofs. The new candidate's
extended endurance attempt then FAILS at joint-phase drain: two ingest ACK
timeouts, maximum commit 7.735 seconds. Baseline/ERP/storefront phases pass;
the 30-minute shared-source phase does not run. Independent checking reconciles
41,518 requests and 12,200 occurrences across 3,364 identical sender/receiver
records with no observed loss and an empty outbox. Fifty-five export failures
recover. The safety fix has not eliminated long commit tails. Candidate
selection and M4 remain open. Next: a bounded crash-safe commit/journal
experiment and focused correction before another full endurance attempt.
[Package-pair proof and retained failure](M4-PACKAGE-PAIR-RECOVERY.md).

14 November 2026: connection replacement testing reproduces resets of
synchronization, busy timeout, cache size and the database page cap. A shared
connector now applies and verifies the policy on every physical connection,
failing closed on setup errors. The new candidate passes full Windows/Linux
unit tests and vet plus all 5,193 CRS cases on each platform. Its four-phase
integrated I/O screen independently reconciles 3,762 requests, forty files and
1,172 occurrences with zero ingest timeouts or export failures; maximum commit
is 1.626 seconds. The selected package remains unchanged. This short result
does not close earlier endurance stalls or power-loss/deployment qualification.
Next: actual prior/new package upgrade and rollback, then full extended
endurance on the new candidate. M4-DUR-001, M4-IO-016 and M4 remain open.
[Exact candidate identities, correction and evidence](M4-CONNECTION-POLICY.md).

14 November 2026: current event-store and collector source now requires
DELETE/EXTRA synchronization and verifies effective settings at startup. This
corrects a last-commit power-loss gap in the historical DELETE/FULL policy;
process-kill recovery tests do not prove power-loss retention. The selected
package remains unchanged/FULL. M4-DUR-001 tracks release and deployment
qualification. Eight isolated pressure profiles reconcile 55,280 records with
zero ingest timeouts or export failures. The 100-ms batching experiment raises
p95 latency, so production stays at 10 ms. The earlier integrated stalls remain
unresolved; M4-IO-016 and M4 stay open. Next: package the EXTRA correction and
qualify native release/recovery/CRS before repeating integrated endurance.
[Comparison, exact scope and evidence](M4-COMMIT-STRATEGIES.md).

14 November 2026: the owned gateway sync trace completes all four short
joint-I/O phases. Independent checking reconciles 3,760 requests, 40 files and
1,176 security occurrences with zero ingestion timeouts; one export failure
recovers. The trace shows 331 repeated journal/directory/journal/database sync
sequences. The largest spends 2.631 seconds in sync calls just before a 2.748-
second commit maximum, supporting flush-dominated latency in this capture.
Tracer overhead is explicit; earlier failures remain unresolved. No runtime or
durability change. Next: compare crash-safe commit/batching strategies while
preserving storage bounds, delivery and recovery contracts. M4-IO-016 stays open.
[Sync trace evidence and limitations](M4-GO-PERSISTENCE-PROBE.md).

14 November 2026: the integrated joint-I/O screen reproduces six ingestion
ACK timeouts and a 7.141-second commit. Closed-capture verification reconciles
all 739 security occurrences with no observed loss. A flat send-attempt counter
across five failure increments supports at least four local outbox-read errors.
The identical repeat fails its baseline with two upstream login 502s before
pressure starts; both failed results are retained, and no pass is claimed.
The opt-in diagnostic adds aligned timing, redacted error classes and strict
scope/evidence checks. No WAF runtime or durability change. Next: trace gateway
sync/commit and local-read waits before selecting a fix. M4-IO-016 stays open.
[Integrated failure evidence and limits](M4-GO-PERSISTENCE-PROBE.md).

14 November 2026: spike investigation narrows the observed interval to I/O
stalls rather than CPU or memory pressure. Controlled actual-persistence
idle/pressure/idle comparisons reconcile every captured database with zero
ingest timeouts, but do not reproduce the multi-second application failure.
Probe pacing now forbids catch-up bursts, and seeding commit maxima are separate
from measured work. No runtime/schema/durability change or root-cause closure.
Next: integrated joint-application I/O contention with redacted export-error
sampling and aligned host/guest observations. M4-IO-016 and M4 remain open.
[Evidence and limitations](M4-GO-PERSISTENCE-PROBE.md).

13 November 2026: the complete instrumented 76-minute endurance repeat passes
all five native and independent gates. Exact accounting covers 73,156 requests,
618 files and 24,520 security occurrences across 7,160 sender/receiver records.
Zero ingest timeouts or dropped writes; four transient export failures recover
and the outbox drains. The owned lab restores and stops gracefully. Commit tails
still reach 4.602 seconds and correlate with a host disk spike; no unique cause
or fix for the earlier failed run is claimed. No runtime or durability change.
Next: investigate that retained I/O/export correlation and controlled contention;
M4 remains open, with deployment qualification, external review and pilot pending.
[Full-run evidence and limits](M4-EXTENDED-ENDURANCE.md).

13 November 2026: browser-publication and Linux process/cgroup I/O timing
now verify against retained source and report bytes. The five one-minute browser
profiles pass; independent checking reconciles 4,314 requests, 50 files and
1,091 security occurrences, with zero ingest timeouts or export failures.
Maximum per-wave report write is 2.717 ms in this short run. The long-run stall
is not reproduced or fixed. No WAF runtime, rules or durability change.
Next: run the complete extended sequence with these measurements, isolate any
recurring stall and correct its demonstrated cause. M4 remains open.
[Timing evidence and limits](M4-EXTENDED-ENDURANCE.md).

13 November 2026: actual Go event-store/export diagnostics use unchanged
candidate packages and seeded 3,500/10,000-row profiles. Idle and timed Windows
artifact-publication comparisons have zero ingest ACK errors, exact captured
payload/sequence/retention/totals accounting. A capture-integration repeat
retains larger ACK tails up to 351.35 ms, with no acknowledgement errors.
These short component runs do not reproduce the integrated endurance failure.
No runtime/schema/durability changes are promoted. Next: full-browser publication
and relevant I/O timing during controlled joint workload, then a measured fix
and complete extended repeat. [Component evidence](M4-GO-PERSISTENCE-PROBE.md).

13 November 2026: bounded idle Windows/owned-WSL storage diagnostics do not
reproduce the extended failure. The Linux FULL/DELETE comparison peaks at
66.64 ms; the Windows comparison peaks at 370.79 ms. Small fresh Python-SQLite
samples cannot qualify the actual Go event/export pipeline or rule out
contention. No production journaling, durability, security or hypervisor setting
changes. Ownership/busy-lab guards and six diagnostic regressions pass. Next:
actual-driver contention and artifact-publication timing, then a corrected
short screen/full endurance repeat. M4 remains open.
[Measurements and limits](M4-STORAGE-DIAGNOSTICS.md).

13 November 2026: the longer browser run is retained as FAILED. The 15-minute
ERP and storefront phases each pass their native checks, but joint abuse
exceeds its schedule and wave-latency budgets and records five ingest ACK
timeouts. All 41,246 captured requests and 11,912 security occurrences reconcile
across 3,519 identical sender/receiver records; the export outbox is empty.
No event loss is found in this capture. The 30-minute shared-source phase did
not run. CPU windows remain below budget, while high guest I/O pressure motivates
storage-path investigation; a unique cause is not established. The lab restores
its configuration and stops. Proxy cancellation and misleading drain diagnostics
are fixed with regressions; all 125 focused tests pass. Next: isolate storage
and artifact-write latency, correct the cause, then rerun the full sequence.
M4 remains open; no business pilot or manual testing started.
[Failure evidence and next investigation](M4-EXTENDED-ENDURANCE.md).

13 November 2026: extended browser/shared-source endurance is running after a
passing one-minute baseline. Its remaining schedule is three 15-minute abuse
phases followed by 30 minutes of shared-source pressure. No extended pass is
claimed yet. Bounded duration validation, independent schedule reconstruction,
longer browser deadlines, sampler coverage and WSL keepalive now support this
run without relaxing workload budgets. All 116 focused checks pass. Next:
verify the complete retained result, reconcile files/events and fix failures.
[Schedule and limits](M4-EXTENDED-ENDURANCE.md).

12 November 2026, live Linux service observations pass before checkpoint and
after restoration in the owned reference lab. The running/installed binary and
policy, process continuity, non-root/no-capability operation, sandbox and finite
systemd memory/task/file settings verify. All four browser recovery phases pass;
four security events and 107 audit records reconcile, eighteen false claims
reject, and the VM shuts down gracefully. All 115 focused checks pass. These
remain local configuration/recovery observations, not stability, capacity or
business deployment qualification. Next: a longer uninterrupted local host and
endurance observation, then selected-deployment qualification, real recipient
and independent supervision evidence, external review and the reviewed pilot.
Manual testing remains deferred. [Evidence and trust limits](M4-DEPLOYMENT-HOST.md).

12 November 2026, deployment-readiness preflight is implemented. Business
pilot entry now requires eight deployment-bound reviews and current bounded
HTTPS checks before creating its evidence database. Lab windows require an
explicit flag and cannot satisfy the business-pilot assessment. The current
local reference is correctly blocked: platform stability, deployment-scoped
reviews, real recipient delivery and independent supervision remain unqualified.
All 110 focused operator-tooling checks pass, including real local HTTPS and
supervised-worker tests. No business pilot started; manual testing stays deferred.
Next: qualify the selected deployment host, TLS/identity and administrator
recovery, actual alert recipients and off-host supervision; obtain independent
review before the reviewed 30-day pilot. [Entry gate and limits](DEPLOYMENT-PREFLIGHT.md).

12 November 2026, qualification failure handling is bounded. The deployment
recovery runner now detects serial kernel panics, bounds SSH startup, preserves
partial output and enforces verified owned-VM shutdown after SSH loss. A live
one-vCPU screen completes 15 seconds of CPU work and ten offline browser
launches with Jiro stopped; a deliberately unreachable shutdown channel tests
fallback poweroff. A two-vCPU boot still exceeds its 120-second deadline, but
capture/shutdown/CPU restoration finish in 135.80 seconds. Both diagnostic
captures independently verify and remain explicitly unqualified. The complete
four-phase browser recovery then passes normally, with four security events,
107 audit records, graceful shutdown and fourteen rejected invalid claims.
All 94 focused checks pass. NEM/Windows Hypervisor Platform is confirmed in
local logs; kernel/boot root cause and platform stability remain open. Next is
deployment-readiness preflight, with actual host/recipient/off-host gates,
independent review and the pilot still required. Personal manual testing is
deferred. [Diagnostics and boundaries](M4-PLATFORM-DIAGNOSTICS.md).


12 November 2026, automated browser TLS/identity recovery passes the named
local reference. Chromium verifies the private-CA chain, rejects untrusted and
wrong-name connections, signs in as a scoped viewer, and recovers local
administrator MFA during provider outage and after restoration. All four
security events and 107 administration records reconcile; twelve invalid claims
reject. The evidence checker now correctly accepts identical pending/received
overlap during at-least-once replay, while rejecting loss/conflicts/final backlog.
Eighty-two focused checks and browser OTP vectors pass. Guest kernel panic and
two-vCPU boot-stall attempts stay failed; the functional pass establishes no
platform stability or sizing. Manual testing remains deferred. Next are lab
platform investigation and actual deployment readiness, recipient/off-host
qualification, external review and the reviewed pilot.
[Browser qualification and limits](M4-BROWSER-IDENTITY.md).


12 November 2026, a new management-certificate-health candidate passes full
Windows/Linux tests, vet and 5,193 CRS cases on each platform, named private-CA
TLS/Keycloak recovery, and deployed independent watchdog supervision. Package
SHA-256 is `d8414dc620a25eb5336c119a2b3a73cd96dc51be5629f7230c23c816cdecde64`.
The new candidate also passes the full 21-minute business/endurance repeat
after correcting competing time synchronization in the owned WSL lab. All
19,346 requests, 178 uploads and 5,868 event occurrences reconcile. The busiest
minute uses 79.44% of the allocation against an 80% cap, leaving narrow margin.
The new candidate now also passes three power cuts, replacement recovery and
the actual previous-to-current upgrade/rollback pair. Exact-build coordinated
fresh-OS business recovery now passes on a clean Ubuntu guest: two databases,
both application volumes, 182 existing files, four new uploads and all four
events verify independently. All 165 requests pass and thirteen invalid claims
reject. The restore helper batches SQL replay while preserving checkpoint bytes
and database durability settings. [Business recovery proof](M4-BUSINESS-RECOVERY.md).
Personal manual testing is deferred until readiness; the early local workspace
is stopped and its saved data is retained.
[Recovery evidence](M4-RECOVERY-REHEARSAL.md),
[manual testing checklist](MANUAL-TESTING.md),
[current operational scope](M4-IDENTITY-OPERATIONS.md).

9 November 2026, coordinated fresh-host business recovery passes on a new
one-vCPU/four-GiB Ubuntu 24.04 VM. Both databases, installed applications,
document/custom volumes and Jiro restore from the retained cold checkpoint,
with the source distro stopped and absent source containers on the target.
All 182 existing files verify, followed by four exact new upload round trips.
Four browser sessions and 164 requests pass. All four security events reconcile,
including both original records and two new blocks. Ten invalid claims reject.
The independent checker verifies retained SQL, volume, binary and database bytes.
Actual deployment TLS/provider recovery,
operator notifications, watchdog supervision, independent review and the pilot
remain open. [Fresh-host business proof](M4-BUSINESS-RECOVERY.md).

9 November 2026, current-package operational repetition passes. Three power cuts,
replacement restore and upgrade/rollback pass. A new stock Ubuntu 24.04 OS then
restores WAF state, verified application TLS, enrolled administrator factors and
authorization. All eighteen final security records and 151 final administration
records reconcile. Fifteen deployed alert cases pass on that target, including
shipped systemd timers and watchdog notification with sampling stopped. Fourteen
alert transitions acknowledge and ten false alert claims reject. A fixture-layout
guard defect is corrected with six regressions. The selected runtime stays the
same. Fresh-host business dependencies, actual deployment certificates/provider
recovery, recipient notification, watchdog supervision, independent review and
the pilot remain open. [Fresh-host proof](M4-FRESH-HOST-RECOVERY.md),
[operational proof](M4-RECOVERY-REHEARSAL.md), [alerts](PILOT-ALERTS.md).

9 November 2026, coordinated business recovery passes. The selected upload-
reservation build restores Dolibarr and PrestaShop schema/data, installed
application state, document/custom volumes and WAF state into isolated
replacement containers/directories in the same owned WSL2 lab. Eight real
browser sessions and eight upload round trips pass. All 178 earlier files plus
four pre-checkpoint files verify after recovery, followed by four new uploads.
Two original security events survive exactly and two new blocks reach the
receiver, with zero storage/delivery failures. Ten false qualification claims
reject and twenty-eight focused checks pass. Source data and failed attempts
remain retained, with the owned lab stopped. M4 remains open for selected-host
repetition, customer TLS/factor recovery, alerts, independent review and the
business pilot. [Recovery evidence and scope](M4-BUSINESS-RECOVERY.md).

## Upload-route reservation candidate

The selected package SHA-256 is
`f7efe1e953fac810f932bb7f59fe373b0fb2b0577b328ecca40b33bd3c097063`.
The Linux server SHA-256 is
`75ee8698e1ef1b5e5bf9e039943d6d2e80e3076354cee343d5dc67a8c38ad3d8`.
At that qualification date, all 505 runtime source files matched the reviewed
public source byte-for-byte. The 14 November EXTRA source correction above
supersedes that match; it is not present in this historical package.
Full Windows and native Linux tests/vet, all 5,193 native Linux CRS cases,
four reservation regressions and real-console save/reload/disable checks pass.

Short run `da17b38e` passes all five phases, with 4,352 requests, fifty exact
files and 1,128 occurrences in 338 identical receiver records. Full run
`37d22b7a` passes baseline, ERP, storefront, simultaneous and shared-source
gates. Verification covers 19,503 requests, 336 sessions, 178 files totaling
127,590,400 bytes, and 6,029 occurrences in 1,805 identical receiver records.
The native probe also verifies 239 previously committed files and forty-nine
previously refused files remain absent. Delivery failures, write failures, ingest timeouts and queue loss remain zero.
Maximum sampling gap is 1.020 seconds and one-minute CPU 64.30%.

The optional exact-route reservation preserves full CRS inspection and all
process/application/client admission limits. The qualified profile raises the
old aggregate client body rate from 160 to 192 KiB/s and burst from 3 to 5 MiB.
ERP reserves 160 KiB/s and 4 MiB for POST /api/index.php/documents/upload.
Other ERP bodies receive 32 KiB/s and 1 MiB. Storefront uses its aggregate
192 KiB/s and 5 MiB. Both applications retain their one-MiB request envelope,
24-MiB client buffer budget, four-CPU/four-GiB allocation and original pass gates.
Same-route abuse shares the reservation. M4 still requires deployment-specific
qualification, independent review and the actual business pilot.
[Results, rejected profiles and configuration](M4-NAT-ABUSE.md).

## Previous published Jiro runtime baseline

Revision `49303daae33019bab2f4260234d94b3cda8e38e6` uses the
`github.com/sidimohammedbouabdallah22-eng/Jiro` module and Jiro console branding.
It resolves Windows short directory names before disposable recovery containment
checks. A regression reproduces the earlier failure and verifies the fix,
including rejection of external state paths.

All nine hosted verification jobs pass on that revision, including both platform
suites, Linux race checks, browser workflows, service packaging, mixed load,
and 5,193 CRS cases on each platform.
[Hosted verification](https://github.com/sidimohammedbouabdallah22-eng/Jiro/actions/runs/42471401755).

The business endurance measurements below identify earlier packaged binaries.
Repeat package-sensitive gates against the selected Jiro release package before
claiming a qualified current release. M4 and the business pilot remain open.

## Jiro export-read recovery candidate

The 8 November follow-up fixes export health remaining failed after a transient
database read timeout when the durable outbox is empty. A failing-before-fix
regression verifies recovery without manufacturing a collector acknowledgement
or receiver-contact timestamp. Local event-store/gateway suites and vet pass.

The package SHA-256 is
`d382caa1fd25f747611c292fa51b57f498c49e02c34488e79509b2944bd99c13`.
The server SHA-256 is
`70d3e58d0ca98c1d104c719fb2beca0c535955dae3d8ad621528db2b9490f56b`.
Two clean-boot two-MiB-burst screens fail their baseline gates, including one
legitimate upload refusal. That profile is rejected for this workload.

The three-MiB-burst baseline passes. Its longer ERP phase completes all browser
workflows but fails latency, coverage, native sampling and one ingest
acknowledgement. All 4,502 requests, fifty-two files and 659 occurrences in 250
identical receiver records reconcile. Remaining abuse phases have not started.
Full package-sensitive qualification remains open.
[Measurements and remaining limits](M4-NAT-ABUSE.md).

The local WSL2 profile reuses this exact packaged server and a checksum-verified
cold business-fixture copy. Its service slice enforces four allocated CPUs and
four GiB aggregate memory, with twelve host CPUs recorded separately. Short
baseline, ERP, storefront and simultaneous-abuse phases pass every workload,
native-resource and delivery gate. Independent evidence verifies 4,265 requests,
forty exact files and 1,043 occurrences in 352 identical receiver records, with
zero ingest timeouts and a maximum 1.005-second native gap. Thirty-two false
claims are rejected. Shared-source upload contention remains unqualified.
These measurements retain their WSL2 service-slice scope.

The subsequent full sequence completes a one-minute baseline and all four
five-minute abuse phases on this exact server. External-source endurance passes
all gates. Verification covers 19,087 requests, 136 exact files, 5,625 occurrences
in 1,792 identical receiver records and forty-two absent refused files. Ingest
timeouts, queue loss, failed writes and export failures are zero. Maximum native
gap is 1.019 seconds and maximum one-minute allocation CPU is 70.18%. Thirty-two
false proofs are rejected. Shared-source uploads remain refused. The WSL2 lab
stops cleanly and the source VM remains off with its original settings. M4 stays
open for shared-source, deployment, independent-review and pilot gates.

## Body-budget candidate 32d099011bde

Candidate `32d099011bde` adds opt-in client/application request-body byte
budgets alongside the existing request-rate, concurrency and buffer controls.
The byte budget is checked atomically before body buffering or inspection.
Unknown lengths reserve the full request envelope. Defaults remain disabled.
The console exposes both rate and burst, with real-browser save/reload/disable
checks. [Configuration semantics](CLIENT-BODY-RATE.md).

Windows and Linux full pipelines pass, including operational tests, vet and
5,193 CRS cases each. Focused Linux race checks cover byte admission, ordinary
rate controls, admission waiting and the completed-body deadline regression.
All 708 runtime files matched its source snapshot when this build was frozen.

The archive SHA-256 is
`7bdfc03cf31dfbc0687d05419714d06c6155b3846c8b7bb232d9dcd75a7c5a36`.
The Linux server SHA-256 is
`3564efa5f9b7feddac52752c3a6641665d72734b14b8411f7d7eb27cbd8c22dc`.

The first guarded abuse screen independently reconciles 4,096 requests,
forty-two committed files and 864 occurrences into 310 identical receiver
records. Twenty-four false proofs are rejected. Individual ERP/storefront
abuse passes, while combined and same-source pressure remain failed screens.
The reduced-burst endurance experiment completed with exact file/event
accounting, but failed coverage, sampling and same-source browser gates.
Its 14,683 requests, 136 committed files and 3,760 occurrences in 1,188 identical
sender/receiver records verify independently. Twenty-four false proofs were
rejected. This profile remains unqualified.
[Abuse results, experiments and limits](M4-NAT-ABUSE.md).

M4 stays open for the remaining workload/resource gates, selected-host sizing,
final-package deployment-sensitive repetitions, independent review and pilot.

The 8 November fixed-schedule screen on this same package reconciles 3,983
requests, forty committed files and 756 occurrences in 282 receiver records.
Its individual-app profiles pass, while simultaneous and shared-source workloads
remain failed. Twenty-nine false proofs are rejected. A two-MiB burst screen
stops at its failed no-abuse baseline. Its forced VM shutdown is retained as a
failure and recovered separately. These are measurement-harness changes and
screens against the named earlier binary. Jiro package-sensitive repetitions
and longer endurance remain open.

## Previous candidate 20031ed996b3

Candidate `20031ed996b3` fixes the completed-body read deadline leaking into
upstream processing. A real-socket regression reproduces an empty GET 200 on
`7be7bc728f08` and passes on the new source. Both Windows and Linux full suites
pass, including operational tests, vet and 5,193 CRS cases each. Focused Linux
race checks pass for deadlines, HTTP/2, streaming and WebSocket behavior.

The archive SHA-256 is
`68f447d28bbc1c17d2c86a63323f590860abbd0d3392ff8312de60f2563cba34`.
The Linux server SHA-256 is
`24e7329d6486daaf48d620b86d7b90b2218a26c86b4d4a27d737ffa620ecc27d`.

The full browser reference and four-wave higher-limit shared-NAT screen pass
on this build. The comparison independently verifies 1,201 requests, seventeen
files and 339 security occurrences. Twelve false claims are rejected. Strict
limits reject normal asset bursts with separate peers and shared NAT. The
higher-limit screen requires fresh abuse qualification before adoption.
[Browser comparison and retained failures](M4-BROWSER-NAT.md).

The qualification index verifies all 707 current runtime source files against
the frozen build and records the exact proof/tool hashes. The VM ends off with
its original one-vCPU allocation restored.
Current qualification index (private lab artifact).

The earlier sustained-abuse and 27-case business functional results below
belong to `7be7bc728f08`. Repeating deployment-sensitive evidence on the final
selected package remains an M4 gate.

## Previous candidate 7be7bc728f08

The previous frozen source is `7be7bc728f08`. It adds the opt-in per-client outstanding
buffer budget, preserving the full individual request envelope. Frozen-source
Linux race checks pass for the gateway and event store. Both Windows and Linux
full pipelines pass, including unit/integration, operational recovery, vet and
5,193/5,193 CRS cases on each. All 19 Dolibarr (`results-22.json`) and eight
PrestaShop (`results-13.json`) functional cases pass with independently checked
captured event payloads. The 31-minute baseline/abuse run passes all six
five-minute windows, verifies 93 file workflows and independently reconciles
9,198 requests and 6,640 security occurrences into 2,346 receiver records.

The qualified profile uses four vCPUs/4 GiB, four application slots, client
concurrency three, rate two/burst four, five-MiB client buffers, one-MiB request
envelopes and one-second bounded admission wait. Thirteen false claims are
rejected. The separate two-peer exhaustion run verifies its two legitimate 503s,
seven retained files, one absent refused file and the prior run's 33 files.
Ten false boundary claims are rejected. Its initial guest boot stall and cold
restart are retained. The VM ends off with its original one-vCPU allocation.

| Gate | Current evidence |
|---|---|
| Sustained directional and simultaneous abuse | `m4-business-abuse-ba78fad7/verification.json` and `fairness-windows.json` |
| Evidence mutation checks | Same fixture, `verifier-negative-tests.json`, thirteen cases |
| Real multi-address exhaustion | `m4-business-abuse-559ae05d/boundary-verification.json` |
| Boundary mutation checks | Same fixture, `boundary-negative-tests.json`, ten cases |
| VM restoration | `artifacts/m4-fairness-cpu-change-20261106.json` |

M4 stays open for full browser/shared-NAT and selected-host workload checks,
final-package deployment repetitions, independent review and the thirty-day
pilot. Details and retained failed profiles appear in
[Sustained business abuse qualification](M4-SUSTAINED-FAIRNESS.md).
[Configuration, sizing and limitations](CLIENT-BUFFER-BUDGET.md).
[Browser and shared-NAT workload qualification](M4-BROWSER-NAT.md).

- Archive SHA-256: `915d46bda6c31df7632500e11d613144205e6e41180e63d72d76710295fd1f9a`
- Linux server SHA-256: `7f9d9af38fc020d62ba18870e768371a08e4d57df1fb130203dd99e35fd76707`

That candidate's evidence index verifies 706 runtime source files against the
frozen candidate and records the platform, workflow, endurance, boundary and VM
restoration proofs. It also records the open M4 gates.
Qualification index (private lab artifact).

# Previous candidate a720777a5f60

Frozen source at this stage: `a720777a5f60`. It includes bounded admission waiting,
upstream idle eviction and recovery of stale export health after a verified
late local checkpoint. Frozen-source focused Linux race checks pass for the
gateway and event store. Both Windows and Linux full pipelines pass, including
unit/integration, operational recovery, vet and 5,193/5,193 CRS cases on each.
Dolibarr (19 cases, `results-21.json`) and PrestaShop (eight cases,
`results-12.json`) pass with independently checked captured event databases.
Both functional runs record four vCPUs/4 GiB and make no capacity claim.
Its retained `be368389` screen fails ERP rate and simultaneous latency gates.
M4 remains open. [Late-checkpoint correction](M4-EXPORT-HEALTH-RECOVERY.md),
[idle-reuse correction](M4-UPSTREAM-IDLE.md).

- Archive SHA-256: `db1e3a078228194094cfcb722aa994cfd4edae5125a00b19ba6dbfb79ebb0ae1`
- Linux server SHA-256: `85e1c984f2abdb62002841f2c7af2f1595df0d323d932d480c1311eab233e9d9`

# Previous candidate 4a145e37f9b5

Frozen source for this stage: `4a145e37f9b5`, containing bounded admission waiting,
truthful refusal summaries and two-second upstream idle eviction. Focused
Linux race checks pass from this exact frozen source, including ambiguous POST
and idempotency safeguards. Both Windows and Linux full pipelines pass, including
unit/integration, operational recovery, vet and 5,193/5,193 CRS cases on each.
Its retained `b003efee` attempt stops on late-checkpoint export health.
M4 remains open. [Failure trace, reproducer and tradeoffs](M4-UPSTREAM-IDLE.md).

- Archive SHA-256: `32d92cae0f809f65232ca47f8da9eb9d3666e27cf5edb2c68be20fb1896b2ae4`
- Linux server SHA-256: `d79a8c70ca294f6c75011e9a738c271df1ff28dd4272035ef46cdc8e4f1a7cea`

# Previous candidate 7507723617cc

The lab executable at this stage is `7507723617cc`; M4 remains open. It adds opt-in
bounded admission waiting and accurate mixed-reason overload summaries.

- Archive SHA-256: `ef9583a607d859bfb89d0cb0ce3293696b3b5e69f17bb0bcf6d63c6da5d43eff`
- Linux server SHA-256: `0506471e4acaa16e82e4c63121624eaa209da4b64fe8e04f8a0c187fffb0f0e5`
- Full Windows/Linux unit/integration and vet checks pass; CRS is 5,193/5,193 on each.
- Focused race checks pass with a corrected test assertion; the frozen test's
  timing failure is retained in `linux-native/admission-race-hardened-test.json`.
- Sustained abuse qualification remains open. Zero-wait, one-vCPU varied-file
  and two-vCPU screens exposed legitimate refusals; the two-vCPU run also has
  one upstream EOF. [Detailed evidence](M4-SUSTAINED-FAIRNESS.md).
- Earlier functional, endurance and operational results below belong to their
  stated packages. They do not automatically qualify this executable.

# Previous candidate 1af405f4227a evidence

Candidate `1af405f4227a` includes the inclusive body-limit correction, safe
buffered-body reopening, client-idempotency replay guard and bounded upstream
failure categories. It is a lab candidate, not an approved release; M4 remains
open and the 30-day pilot has not started.

- Archive: `artifacts/rule-candidate-1af405f4227a/openwaf-rule-candidate-linux-amd64.tar.gz`
- Archive SHA-256: `240d163948dd98bc7b9f1b4b4a77e7b3defd9d9ad381ab158408842c6e071ea7`
- Linux server SHA-256: `488523c66b610e6945d1b66e5a1cd3c94e5ce08bd6d34249fdd7b24229ef166e`
- Coraza downstream identity remains `openwaf-ascii-presence-v1`; CRS 4.30.0.

| Gate | Exact-build evidence | Scope/status |
|---|---|---|
| Windows unit/integration, vet, vulnerability scan, connector comparison | Candidate `result.json` and logs | Passed; vulnerability evidence is time-specific |
| Linux unit/integration and vet | Candidate `linux-native/result.json` | Passed with packaged binaries |
| Full CRS | Candidate Windows/Linux regression reports | 5,193/5,193 on each platform; no failures/errors/skips/ignored cases |
| Connector race checks | Candidate `linux-native/focused-race.json` | Passed: inclusive boundaries, safe reconnect, lost response, untrusted idempotency headers and sanitized diagnostics |
| Joint business qualification | `artifacts/m4-business-joint-dce48ae1/result.json`, `verification.json` | 1,013 requests; 32-client bursts, native/exact-limit uploads, two-app admission fairness, heavy screen and five-minute lower-rate endurance |
| Longer joint business endurance | `artifacts/m4-business-joint-1d4bc198/result.json`, `verification.json`, `endurance-windows.json` | 30 minutes, 2,250 successful endurance requests; all six five-minute windows pass and all 2,888 suite requests reconcile |
| Real-business CPU abuse | Failed `artifacts/m4-business-abuse-55d4a9d2/failure-verification.json`; passing bounded `artifacts/m4-business-abuse-8c5e3522/verification.json` | Eight-slot Unicode causes eight timeouts; one-slot and body/rate mitigations measured over 90-second screens; all 1,364 mitigation requests and 911 security occurrences reconcile |
| Dolibarr 24.0.1 | `artifacts/m4-business-2be162b6/results-20.json` | All 19 cases repeated; captured event payloads independently verified |
| PrestaShop 9.2.0 | `artifacts/m4-business-77aadf7d/results-11.json` | All eight cases repeated; login, cart removal/re-addition, unpaid checkout and paged events independently verified |

The joint heavy screen is deliberately **outside** the accepted operating
profile: 26 refusals among 180 requests, 98.57% observed CPU and 2,635.706-ms
storefront p95. The lower profile completes all 375 requests with 758.974-ms
storefront p95 and 42.45% observed CPU. This is a five-minute controlled lab
result, not customer sizing or CPU isolation. All 47 security occurrences
reconcile with 27 durable/exported records; no transport failure occurred in
this run. Failed predecessors remain retained and the original large-upload
502 has not been causally explained by the small-body reconnect regression.
[Workload, corrections and limits](M4-JOINT-BUSINESS.md)

The same executable subsequently passes thirty minutes of joint business load,
with all six five-minute windows within budget. Real-business CPU abuse confirms
that large Unicode can overrun HTTP deadlines under wide admission. One slot
preserves storefront responsiveness but saturates CPU; the stricter 64-KiB,
one-request/second profile has headroom in short screens and rejects the larger
legitimate workflow. Neither is hard CPU isolation or customer sizing. Failed
screens remain failed. [Extended evidence and limits](M4-JOINT-ENDURANCE-ABUSE.md)

The longer reference endurance, verified-TLS/identity suite, operational recovery,
rollback, clean-OS restoration and deployed-alert evidence below belong to
`5777d82f469c`, not this newer executable. Repeat deployment-sensitive gates on
the final pilot package before M4 closure. M2/M3 historical closure is unchanged.

# Previous candidate 5777d82f469c (historical evidence)

Candidate `5777d82f469c` preserves validated schema-2 HTTP Host for application
virtual hosts/canonical redirects. It is a lab candidate, not an approved release.

- Archive: `artifacts/rule-candidate-5777d82f469c/openwaf-rule-candidate-linux-amd64.tar.gz`
- Archive SHA-256: `7bfe3b73b7a11318302662ad31e3ec36e671a25d88ff2f5bf182ff1a9c922cb2`
- Server SHA-256: `cef0916699fa8adef803c46e74d2a73f995156b15a550f5304283a0d3216794f`
- Coraza downstream identity: `openwaf-ascii-presence-v1`; CRS 4.30.0.

| Gate | Current-build evidence | Scope/status |
|---|---|---|
| Windows full unit/integration, vet, dependency and connector comparison | Candidate `result.json` and stage logs | Passed; a dependency check is time-specific, not a permanent vulnerability guarantee |
| Linux full unit/integration and vet | Candidate `linux-native/result.json` | Passed with packaged Linux executables |
| Full CRS | Candidate Windows/Linux `*crs-regression.json` | 5,193/5,193 on each platform; no failure/error/skip/ignored cases |
| Routing/identity race checks | Focused Linux test run | Passed; fixed target still selects dialing/TLS SNI |
| Dolibarr 24.0.1 | `artifacts/m4-business-2be162b6/results-19.json` | 19 cases; native CSV import/multipart, contacts/orders, reader boundaries and customer-form CSRF |
| PrestaShop 9.2.0 | `artifacts/m4-business-77aadf7d/results-10.json` | Eight cases; bad-password rejection, cart removal/re-addition, unpaid order and post-load paged history |
| Exact upgrade/rollback and current-build replacement | `artifacts/m2-operational-d3cee4f8/result.json` | Passed: three interrupted writes, five factor/authorization proofs, copied deployment assets and independent receipts |
| Colocated reference endurance | `artifacts/m4-capacity-ca881f91` | Passed: five requests/second, five-minute steady and 30-minute combined phase; 11,342 frontend requests accounted and complete captured event reconciliation |
| Verified-TLS H1/H2/resumption repetitions | `artifacts/m4-capacity-9e974725` | Passed: three 600-request modes and nine extra checks; all 1,846 requests and 459 security occurrences accounted |
| Real identity-provider lifecycle repetition | `artifacts/m4-lab-25395e39` | All 22 fresh application/identity cases pass; provider settings restored. Customer TLS/client/factor recovery remains open |
| Initial real-business load profiles | `artifacts/m4-business-capacity-7578cf05` and `0cbb4619` | Passed separately: 5 requests/second for ten minutes per cohort; all 6,960 protected screen/endurance requests accounted |
| Full business matrix and deployment capacity | Functional/load subsets above | Native export, broader roles/CSRF, back-office coverage, concurrency/large formats, joint contention and actual workload budgets remain open |
| Fresh-host recovery | `artifacts/m4-fresh-restore-df422373` | Passed on a separate clean Ubuntu 24.04 amd64 OS; WAF/receiver state and controlled backends, not business-database DR |
| Deployed faults and alert transport | `artifacts/m4-alerts-bdf3989b` | Passed: 14 cases, 12 acknowledged transitions, actual isolated ENOSPC and real missing-sample timeout; one intentional unacknowledged event write accounted |
| Operator alerts and supervision | Local receiver/service evidence above | Open: actual recipient notification, automatic scheduling and independent supervision need deployment qualification |
| Reviewed pilot | No continuous business host/owner/reviewer selected | Not started; requires 30 actual consecutive reviewed days |
| Independent review | Downstream patch and broader security review pending | Open; automated regression does not replace review |

The 30-minute endurance reference does not include PrestaShop/Dolibarr. Separate
business profiles now cover ERP API reads/writes/uploads and storefront reads
on a one-vCPU/4-GiB VM, one cohort at a time. Ten-minute p95 is 111.617 ms for
Dolibarr and 251.230 ms for PrestaShop; higher observed phase-average CPU measures
are 13.40% and 53.01%. These are tested points, not maximum throughput or SMB
sizing claims. Virtualized CPU counters disagree; the checker enforces both
readings conservatively. [Profile, evidence and limits](M4-BUSINESS-CAPACITY.md)
ARM64 and physical host/controller power failure remain separate qualifications.

Fresh-host recovery independently verifies all 16 checkpoint events, two new
attack events, all 165 current independent audit-receiver records and all 151
captured restored-journal records, including shutdown delivery. Policies,
history, six TLS/credential/authentication assets and accounts/authorization
survive. Browser passkey/TOTP, password login, scoped authorization and verified
TLS traffic pass; both VMs end powered off. This is a new OS from the pinned
stock image, not a donor clone. [Evidence, findings and scope](M4-FRESH-HOST-RECOVERY.md)

The alert watchdog now durably retries bounded, credential-free webhook payloads.
Certificate reload rejection, security/audit export outages, event-storage full,
unreadable evidence and a real 182-second sample gap produce alerts and recover.
Exact acknowledgements, uncertain-ack replay/deduplication and captured sender/
receiver bytes verify. Disk-full deliberately loses one unacknowledged write;
the test records it explicitly and does not claim lossless operation on a full
disk. The runtime binary is unchanged. [Alert setup and limits](PILOT-ALERTS.md)

The 30-minute phase completed 9,000/9,000 requests with zero network errors,
unexpected verdicts, generator refusals or scheduler delays over 100 ms. Scheduled
latency: p95 479.593 ms, p99 759.323 ms, maximum 1,638.788 ms. The gateway used
6.36% of one guest vCPU by Linux process accounting, with sampled phase peak RSS
101.41 MiB and lifetime HWM 113.125 MiB; one gateway PID was observed throughout.
These are virtualized guest observations under the recorded profile, not
physical-host or customer sizing guarantees.

The full run's 2,746 records/2,789 occurrences match the independent receiver's
IDs, payloads and totals. Known status occurrences reconcile: 2,735 rule blocks,
eight body-limit refusals, two deliberately induced backend failures and 44
admission refusals from the fairness check. Persistence errors, drops, failed
writes, ingest timeouts and final pending writes/exports are zero. Sustained
operating budgets and complete native/management measurement coverage pass.
Older owned packaged test services were stopped before measurement; the
`profile-isolation.json` snapshot records their inactive state.

Independent verification: `artifacts/m4-capacity-ca881f91/verification.json`.
Stopped database bundle SHA-256:
`c860e0deb96e9507bb16ef383954c524a51ac2f12d37e640b1a55e1861c0730c`.
The orchestration record `artifacts/m4-host-preservation-endurance-20261105.json`
confirms successful verification and final VM poweroff. No VM, fixture or failed
evidence was deleted.

## Current-build TLS and real-provider repeat

The verified-TLS repetition passes with full native/management coverage, zero
loss/write/ingest errors and fully drained delivery. Each mode runs 600 requests
at five requests/second for two minutes:

| Mode | Observed p95 | Connections | Reused requests |
|---|---:|---:|---:|
| Fresh HTTP/1.1 TLS | 232.556 ms | 600 | 0 |
| Persistent HTTP/1.1 TLS | 701.875 ms | 9 | 591 |
| Persistent HTTP/2 TLS | 184.947 ms | 3 | 597 |

These consecutive lab observations are not a comparative protocol benchmark or
customer sizing result. Nine additional checks pass: complete TLS-1.2 mixed
corpus; HTTP/1 and HTTP/2 large-body verdicts; three overlapping HTTP/2 streams
on one warmed verified connection; nine resumptions in ten TLS-1.3 connections;
HTTP/1 and HTTP/2 SNI/Host mismatch rejection; untrusted-CA rejection; wrong
certificate-hostname rejection. Certificate verification remains enabled.

Captured sender/receiver databases match 458 records/459 occurrences, including
455 rule blocks, two body-limit refusals and two hostname-mismatch occurrences.
The bundle SHA-256 is
`63cb09e5270f5df9e259cc06d836348cb297fa564372e52212621e2421c520cf`.
Independent evidence: `artifacts/m4-capacity-9e974725/verification.json`.

The fresh DVWA/WordPress/Keycloak fixture passes all 22 cases on this exact server:
paired direct exploits/WAF blocks, publishing/search/multipart/tuning, real OTP
LoA2 with local viewer/application grants, genuine LoA1 rejection, local unlink,
changed signing keys, real-time expiry, local/provider disable behavior, provider
outage/recovery and least-privilege pilot monitoring. Its settings are restored
and its source snapshots and packaged executable verified independently.
`artifacts/m4-lab-25395e39/verification.json` includes eight rejected proof
mutations. The later business expansion supplies 49 scoped application/identity
cases across this build's three cohorts (22 + 19 + 8), not a complete business
workflow matrix. Native ERP import/multipart and the post-load storefront
repetition are recorded separately in the business evidence.

The provider uses the existing isolated HTTP-loopback/public-client/PKCE lab
profile. It does not qualify a customer's HTTPS identity topology, factor
recovery or immediate provider-side revocation of existing local sessions.
Provider disable blocks new login; local revocation or expiry bounds existing
sessions. The private CA is a transport-test CA, not a production certificate.

Fresh application qualification now preserves its six measurement sources,
checks package/executable identity in both host and guest, refuses silent reuse
with another package or overwrite of existing results, and checks source drift
around browser execution. Low-space and tampered-package preflights were tested
to fail before filesystem/service changes. These are harness changes; the
qualified production executable remains unchanged.

The sequence record `artifacts/m4-current-transports-identity-20261105.json`
identifies both successful runs and verifies final VM poweroff. All fixtures,
private credentials and evidence remain retained under their existing access
controls; no pilot clock has started.

Historical M2/M3 closure and prior-binary studies remain valid within their
recorded scope. Do not combine different executable identities into one claimed
current-build qualification. [Roadmap](../ROADMAP.md), [business scope](M4-BUSINESS-RESULTS.md),
[recovery scope](M4-RECOVERY-REHEARSAL.md)
