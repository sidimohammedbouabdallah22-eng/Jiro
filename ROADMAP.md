# Jiro roadmap toward a dependable small-business WAF

The nine-minute policy history endurance run passed on the owned replica.
It completed 590 authenticated reads over the 1,000-revision chain, 1,080
page checks and 18 verified uploads. All 580 prior receipts were preserved
and the replica was restored and stopped. Next run a longer combined soak
with history-list and snapshot reads in the same workload. M4 remains open.
[Measured results](docs/M4-HISTORY-ENDURANCE.md).


25 November 2026, policy history contention screen passed.
A five-minute run on the four-CPU, 4 GiB replica completed 294 authenticated
reads over a 1,000-revision chain alongside 600 page checks and ten verified
upload workflows. All 580 historical receipts were preserved. The highest
60-interval CPU average was 26.85%. Next run longer joint endurance with
policy reads in the workload. M4 and pilot entry remain open.
[Measurements and scope](docs/M4-HISTORY-CONTENTION-SCREEN.md).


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
[Exact subject, measurements and scope](docs/M4-HTTPS-ALLOCATION-SCREEN.md).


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
[Evidence, storage recovery and remaining gate](docs/M4-CGROUP-ACCOUNTING.md).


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
[Measurements, integrity contract and remaining work](docs/M4-HISTORY-VERIFICATION.md).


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
[Recovery, exact candidate, evidence and limits](docs/M4-POLICY-PUBLICATION.md).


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
[Procedure, evidence and limits](docs/M4-AUDIT-ARCHIVE.md).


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
[Exact package, deployment and remaining gates](docs/M4-CORRECTIVE-DEPLOYMENT.md).


20 November 2026, untrusted audit filling mitigated in source.
Denials and new public authentication intents have bounded audit admission;
admitted outcomes reserve bytes and untrusted work cannot spend one MiB of
recovery headroom. A 500-request flood, real near-limit reopen, viewer-role
bypass check and audited recovery change pass. An 80-percent capacity warning
is visible while traffic remains ready. No records are deleted and no durable
intent requirement is bypassed. Full Go tests pass on Windows. Trusted journal
capacity and archive lifecycle remain open. Next qualify maintenance handling
and its archive/recovery guarantees before candidate deployment. M4 stays open.
[Bounded audit admission and remaining gate](docs/M4-AUDIT-ADMISSION.md).

20 November 2026, administrator throttle isolation corrected in source.
HTTP regressions reproduce the prior ten-failure cross-account/bootstrap lockout
and pass with bounded per-account/per-peer budgets and a higher process ceiling.
Verified bootstrap login retains audit requirements. A valid near-full 32-MiB
journal reproduces audit exhaustion; login and writes fail while authenticated
inspection and application traffic continue. That S2 capacity gate remains open.
The full Go suite passes on Windows. Next implement bounded audit admission and
capacity recovery with retained audit/export guarantees. No new package is
deployed; M4 and pilot entry remain open.
[Isolation results and open audit gate](docs/M4-ADMIN-AVAILABILITY.md).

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
[Findings, reproduced regressions and remaining gates](docs/M4-CORE-REVIEW.md).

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
[Prepared subject and remaining capacity gate](docs/M4-WSL2-HTTPS-PREPARATION.md).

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
[Endurance results and scope](docs/M4-WSL2-ENDURANCE.md).

20 November 2026, bounded WSL2 replay passes all five browser/abuse phases.
The independent checker verifies 4,267 requests, 80 sessions, 50 checksum-verified
700-KiB uploads and exact delivery of 1,051 security-event occurrences. No ingest
timeouts, drops, write failures or export failures are recorded. All phase
navigation p95 values also meet the separate two-second target. Cleanup and
owned lab shutdown pass; approximately 28 GiB remains free. This HTTP fixture
screen does not close the recovered HTTPS/Keycloak profile or the original
uncertain acknowledgement. Next run five-minute adverse phases on WSL2, then
qualify the HTTPS/identity deployment on a stable path. M4 remains open.
[Replay results and scope](docs/M4-WSL2-REPLAY.md).

20 November 2026, scheduling diagnostics and boot-freshness health fix.
Resource sampling is separated from the generator and worker pools are isolated.
A partial traced run has no acknowledgement timeout, but its untraced control
hits a guest RCU/timer stall before load on the four-vCPU VirtualBox/NEM path.
That control is rejected. The one-vCPU reference is recovered and healthy.
A deployed health-helper fix prevents prior-boot observations from announcing
recovery. Capacity and the original acknowledgement issue remain open.
Next prepare a disk-budgeted replay in the isolated WSL2 capacity lab.
[Diagnostic evidence and disposition](docs/M4-SCHEDULING-ACK-DIAGNOSTICS.md).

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
[Profile evidence and review scope](docs/M4-REFERENCE-PROFILE.md).

19 November 2026, fresh-OS recovery and human phone verification complete.
The new Ubuntu guest passes 19 recovery checks, both browser phases, restored
OS reboot and the maintainer's existing phone MFA sign-in. Windows and Ubuntu
evidence checks pass. The repaired identity relay follows a changed Docker
address after reboot. The disposable VM is retired and approximately 31.7 GiB
is free on Windows. This uses the same physical PC. The encrypted startup
repair supplement now passes private Drive upload, downloaded-file hashes and
restore verification. The logon worker now handles aborted guests. The virtual
uplink drill failed recovery. Two instrumented repeats now pass without manual
intervention or a reboot, while the original intermittent failure remains
unexplained. The actual Windows restart and interactive-logon recovery pass in
340 seconds from boot. Physical Ethernet loss/recovery now passes automated
checks with local services remaining healthy; the maintainer confirms both
external HealthchecksBot DOWN/UP messages. A controlled NAT-backend reattachment
also passes without a reboot, but the original fault remains unresolved. The
entry review now indexes the updated recovery evidence and retains the host
availability and independent-review gates. Next prepare deployment operator
review records and selected workload/resource-profile qualification.
[Network recovery screen](docs/M4-NETWORK-RECOVERY.md).
[PC recovery status](docs/M4-PC-RECOVERY.md).
M4 is open.
[Fresh-OS proof and remaining work](docs/M4-FRESH-OS-PHONE-RECOVERY.md).

17 November 2026, clean-destination business and phone-state recovery. Three
databases and both ERP volume inventories match the baseline. The post-phone
native state, two browser phases, scoped SSO, service restart, retrieved backup
key and human phone sign-in pass. New volumes and networks run in the existing
VM. Discard/streaming fixes and archived-cohort retirement keep storage bounded.
Next is fresh-OS/host recovery qualification. M4 remains open.
[Recovery proof and remaining gates](docs/M4-CLEAN-DESTINATION-RECOVERY.md).

17 November 2026, encrypted off-PC recovery and human MFA. The maintainer
completes phone enrollment, supplied-credential recovery, session revocation and
replacement-factor sign-in. Eighteen encrypted business-checkpoint parts, the
recovery kit and a later native Jiro checkpoint pass Drive readback verification.
The later checkpoint preserves the new phone account without copying application
volumes. Next is the clean-destination combined restore plan and storage budget.
M4 remains open.
[Qualification and remaining work](docs/M4-ENCRYPTED-BACKUP-AND-HUMAN-MFA.md).

17 November 2026, updated pilot-entry review. Current same-host recovery,
rotated-key authorization state and confirmed local/external Telegram delivery
are recorded. The desktop remains an intermittent lab host. Eight entry gates
now distinguish completed reference checks from deployment-specific evidence.
Next is a measured storage/recovery-space budget and clean-destination recovery
plan, with human factor and backup-custody choices requested. M4 remains open.
[Current gates and next steps](docs/M4-PILOT-ENTRY-REVIEW.md).

17 November 2026, coordinated cold restore of the current business reference.
Jiro, Keycloak and both applications restore into separate state and data
volumes with the rotated signing key and current authorization. Seventeen checks
and two browser phases pass, including durable token revocation and bootstrap
rotation. The full 97-member checkpoint is verified in restricted local storage.
The next step is an updated pilot-entry review. M4 remains open.
[Recovery evidence and remaining gates](docs/M4-COORDINATED-RESTORE.md).

17 November 2026, signing-key rotation and account revocation on the persistent
business deployment. Twenty-six lifecycle checks, three browser phases and two
independently verified token signatures pass. Local revocation survives restart,
provider disablement blocks new login and expiry bounds the retained session.
The rotated key persists and previous verification material remains for rollover.
Next is coordinated recovery with the current keys and authorization state.
[Lifecycle evidence and remaining M4 gates](docs/M4-IDENTITY-LIFECYCLE.md).

17 November 2026, identity recovery on the persistent ERP/storefront reference.
Real Keycloak SSO, provider outage, local MFA recovery, database replay and
replacement TLS/client-credential assets pass with four browser phases. The
observer now includes provider discovery checks and preserves the previous
window with its recorded availability gap. M4 remains open. Provider key rotation
and account revocation on this deployment are next.
[Qualification and remaining gates](docs/M4-REFERENCE-IDENTITY-RECOVERY.md).

16 November 2026, HTTPS management and enforced administrator MFA. The
ERP/storefront reference passes factor loss/re-enrollment, password and recovery
credential rotation, restored-state activation and management certificate
recovery. Two real browser phases and separate Windows/Linux capture verification
pass. Identity-provider recovery and human factor custody remain entry work.
[Qualification and remaining M4 gates](docs/M4-MANAGEMENT-RECOVERY.md).

16 November 2026, local storage and recovery review. The reference gateway
passes packaged hardening checks and all four business containers have rotating
logs. Saved-state startup now uses a tested clean shutdown/cold-start workaround.
Two firmware reboot failures remain retained. Deployment authentication,
selected-profile qualification and independent review remain open.
[Evidence and next work](docs/M4-LOCAL-STORAGE-RECOVERY.md).

16 November 2026, persistent local reference observation. The restored ERP and
storefront now have one-minute evidence, Telegram delivery and independent
watchdog timers. A Windows logon task runs a health-gated external heartbeat.
The local scope is one-vCPU functional observation. Business-pilot entry and
independent review remain open. [Operation and qualification](docs/M4-LOCAL-OBSERVATION.md).

16 November 2026, Telegram route enrollment. The watchdog and supervisor now
support direct Telegram delivery through their existing durable outboxes.
A dedicated bot is enrolled in the maintainer's private chat. A harmless setup
notification receives a verified API acknowledgement and human receipt
confirmation, with an empty test outbox. Credentials and recipient identifiers
are retained in restricted local configuration. Windows and native Linux
monitoring suites pass 51 tests each. Telegram retries can repeat an accepted
message after an ambiguous network failure, carrying the same event ID.
Persistent deployment, off-PC availability monitoring and the remaining pilot
entry reviews are pending. [Integration and operating contract](docs/TELEGRAM-ALERTS.md).


16 November 2026, disk-constrained monitoring qualification. Two watchdog
defects are corrected. A healthy sample committed during observation can no
longer produce a false time-invalid incident, and a failed first initialization
leaves a retryable state path. Four real disk-full/recovery cases pass inside
a sixteen-MiB tmpfs, with six retained databases and all six receiver records
independently verified. The updated companion tools also pass the complete
15-case deployed alert/watchdog rehearsal on the endurance-tested package.
Windows focused tests and native Linux pilot tests pass. Actual deployment,
recipient receipt, independent review and the 30-day business pilot remain open.
[Evidence, storage footprint and scope](docs/M4-MONITOR-STORAGE.md).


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
[Qualification and retained failures](docs/M4-RETENTION-DEPLOYMENT.md).


15 November 2026, completed retention-index qualification. Package `29a27ddc...`
passes the independently checked 76-minute profile with a 250% gateway CPU
quota and `GOMAXPROCS=3` within the four-CPU/four-GiB lab. All 72,795 requests,
618 uploads and 24,090 occurrences in 7,162 records reconcile. Ingestion
timeouts, drops, write failures and export failures are zero. Peak write/retry
time is 1,810.265 ms. Every latency and resource budget passes, with peak
minute CPU at 61.221%. The earlier two-core upload-latency failure remains
retained. Next qualify fresh-host recovery and deployment-specific storage,
TLS, identity recovery and alerts on this exact package/profile. Independent
review and the 30-day business pilot remain open.
[Evidence](docs/M4-FLUSH-AND-RETENTION.md).

15 November 2026, flush follow-up. The retention-budget covering index fixes
measured logical-read amplification. Package `29a27ddc...` passes regression,
recovery and short I/O checks. Its full two-core workload completes with zero
ingestion timeouts, drops or write failures, but upload latency exceeds the
existing budget. Next screen a 2.5-core gateway quota, then repeat extended
qualification on that explicit profile. M4 deployment, review and pilot gates
remain open. [Evidence](docs/M4-FLUSH-AND-RETENTION.md).

15 November 2026, extended follow-up: the exclusive-owner package completes the
full 76-minute sequence with exact file/event accounting and zero storage or
export errors. One shared-source minute exceeds CPU headroom (81.198% vs 80%),
so full-profile qualification remains open. A two-core gateway short screen
passes, but its extended repeat fails joint drain with four ACK timeouts and a
13.198-second commit. All recorded events and 376 files independently reconcile.
Next investigate the overlapping I/O stalls and slow flush path before another
persistence correction and extended repeat. Deployment/review/pilot
gates remain open. [Evidence](docs/M4-EXTENDED-ENDURANCE.md).

15 November 2026: the exclusive-owner candidate retains durability/resource
budgets and passes complete package recovery after fixing rollback ownership,
early termination handling and cold-journal cleanup. Windows and native Linux
regression/vet/CRS and the four-phase short I/O screen pass, with exact event
accounting and zero ingestion timeouts. Next: repeat extended joint/shared-source
endurance on this exact package. M4-IO-016 and the
business deployment/pilot gates stay open.
[Qualification contracts and retained failures](docs/M4-EXCLUSIVE-OWNERSHIP.md).

14 November 2026: the owned gateway sync trace completes all four short
joint-I/O phases. Independent checking reconciles 3,760 requests, 40 files and
1,176 security occurrences with zero ingestion timeouts; one export failure
recovers. The trace shows 331 repeated journal/directory/journal/database sync
sequences. The largest spends 2.631 seconds in sync calls just before a 2.748-
second commit maximum, supporting flush-dominated latency in this capture.
Tracer overhead is explicit; earlier failures remain unresolved. No runtime or
durability change. Next: compare crash-safe commit/batching strategies while
preserving storage bounds, delivery and recovery contracts. M4-IO-016 stays open.
[Sync trace evidence and limitations](docs/M4-GO-PERSISTENCE-PROBE.md).

14 November 2026: the integrated joint-I/O screen reproduces six ingestion
ACK timeouts and a 7.141-second commit. Closed-capture verification reconciles
all 739 security occurrences with no observed loss. A flat send-attempt counter
across five failure increments supports at least four local outbox-read errors.
The identical repeat fails its baseline with two upstream login 502s before
pressure starts; both failed results are retained, and no pass is claimed.
The opt-in diagnostic adds aligned timing, redacted error classes and strict
scope/evidence checks. No WAF runtime or durability change. Next: trace gateway
sync/commit and local-read waits before selecting a fix. M4-IO-016 stays open.
[Integrated failure evidence and limits](docs/M4-GO-PERSISTENCE-PROBE.md).

14 November 2026: spike investigation narrows the observed interval to I/O
stalls rather than CPU or memory pressure. Controlled actual-persistence
idle/pressure/idle comparisons reconcile every captured database with zero
ingest timeouts, but do not reproduce the multi-second application failure.
Probe pacing now forbids catch-up bursts, and seeding commit maxima are separate
from measured work. No runtime/schema/durability change or root-cause closure.
Next: integrated joint-application I/O contention with redacted export-error
sampling and aligned host/guest observations. M4-IO-016 and M4 remain open.
[Evidence and limitations](docs/M4-GO-PERSISTENCE-PROBE.md).

13 November 2026: the complete instrumented 76-minute endurance repeat passes
all five native and independent gates. Exact accounting covers 73,156 requests,
618 files and 24,520 security occurrences across 7,160 sender/receiver records.
Zero ingest timeouts or dropped writes; four transient export failures recover
and the outbox drains. The owned lab restores and stops gracefully. Commit tails
still reach 4.602 seconds and correlate with a host disk spike; no unique cause
or fix for the earlier failed run is claimed. No runtime or durability change.
Next: investigate that retained I/O/export correlation and controlled contention;
M4 remains open, with deployment qualification, external review and pilot pending.
[Full-run evidence and limits](docs/M4-EXTENDED-ENDURANCE.md).

13 November 2026: browser-publication and Linux process/cgroup I/O timing
now verify against retained source and report bytes. The five one-minute browser
profiles pass; independent checking reconciles 4,314 requests, 50 files and
1,091 security occurrences, with zero ingest timeouts or export failures.
Maximum per-wave report write is 2.717 ms in this short run. The long-run stall
is not reproduced or fixed. No WAF runtime, rules or durability change.
Next: run the complete extended sequence with these measurements, isolate any
recurring stall and correct its demonstrated cause. M4 remains open.
[Timing evidence and limits](docs/M4-EXTENDED-ENDURANCE.md).

13 November 2026: actual Go event-store/export diagnostics use unchanged
candidate packages and seeded 3,500/10,000-row profiles. Idle and timed Windows
artifact-publication comparisons have zero ingest ACK errors, exact captured
payload/sequence/retention/totals accounting. A capture-integration repeat
retains larger ACK tails up to 351.35 ms, with no acknowledgement errors.
These short component runs do not reproduce the integrated endurance failure.
No runtime/schema/durability changes are promoted. Next: full-browser publication
and relevant I/O timing during controlled joint workload, then a measured fix
and complete extended repeat. [Component evidence](docs/M4-GO-PERSISTENCE-PROBE.md).

13 November 2026: bounded idle Windows/owned-WSL storage diagnostics do not
reproduce the extended failure. The Linux FULL/DELETE comparison peaks at
66.64 ms; the Windows comparison peaks at 370.79 ms. Small fresh Python-SQLite
samples cannot qualify the actual Go event/export pipeline or rule out
contention. No production journaling, durability, security or hypervisor setting
changes. Ownership/busy-lab guards and six diagnostic regressions pass. Next:
actual-driver contention and artifact-publication timing, then a corrected
short screen/full endurance repeat. M4 remains open.
[Measurements and limits](docs/M4-STORAGE-DIAGNOSTICS.md).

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
[Failure evidence and next investigation](docs/M4-EXTENDED-ENDURANCE.md).

13 November 2026: extended browser/shared-source endurance is running after a
passing one-minute baseline. Its remaining schedule is three 15-minute abuse
phases followed by 30 minutes of shared-source pressure. No extended pass is
claimed yet. Bounded duration validation, independent schedule reconstruction,
longer browser deadlines, sampler coverage and WSL keepalive now support this
run without relaxing workload budgets. All 116 focused checks pass. Next:
verify the complete retained result, reconcile files/events and fix failures.
[Schedule and limits](docs/M4-EXTENDED-ENDURANCE.md).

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
Manual testing remains deferred. [Evidence and trust limits](docs/M4-DEPLOYMENT-HOST.md).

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
review before the reviewed 30-day pilot. [Entry gate and limits](docs/DEPLOYMENT-PREFLIGHT.md).

M4 diagnostic update on 12 November 2026. Bounded owned-VM failure handling
now preserves serial/partial output and shuts down after lost SSH. Controlled
cleanup and two-vCPU boot-deadline probes verify; the latter stays failed. A
full guarded browser recovery repeat passes with graceful shutdown and exact
record reconciliation. The underlying kernel/boot instability remains open.
Next are deployment-readiness preflight, actual host/trust/recovery/recipient/
off-host qualification, independent review and the reviewed pilot. Manual
testing stays deferred. [Evidence and limits](docs/M4-PLATFORM-DIAGNOSTICS.md).

M4 browser update on 12 November 2026. The named local reference now passes
actual headless browser SSO, certificate rejection/trust, provider-outage local
MFA and both sign-in methods after restoration. Exact security/audit records
verify. These are functional local results; retained kernel-panic and boot-stall
attempts leave platform stability open. Next are lab platform investigation and
selected-deployment readiness/recipient/off-host checks, external review and
the reviewed pilot. Personal manual testing stays deferred.
[Browser proof and boundaries](docs/M4-BROWSER-IDENTITY.md).

M4 priority correction on 12 November 2026. The maintainer deferred personal
manual testing until the WAF is ready. The early manual workspace is stopped,
its data is preserved, and it is outside the current execution queue. The exact
current build already passes interruption, replacement and upgrade/rollback
repetition. Clean-OS coordinated recovery of Jiro, Dolibarr and PrestaShop
on this same package now also passes independent verification. A row-at-a-time
SQL restore inefficiency is corrected without changing backup bytes or server
durability. Next are selected-deployment qualification, independent review and
the reviewed pilot. No manual session is scheduled now.
[Current business recovery evidence](docs/M4-BUSINESS-RECOVERY.md).
[Recovery evidence](docs/M4-RECOVERY-REHEARSAL.md).

M4 update on 12 November 2026. Management certificate health now participates
in gateway health/status/metrics. The resulting candidate passes full tests,
vet and 5,193 CRS cases on both platforms, named local TLS and Keycloak recovery,
and independent watchdog supervision. Exact pending-event recovery and all final
receiver bytes verify. The new candidate also passes full business/endurance
repetition after fixing the owned WSL time-sync conflict and resource replay
boundary. Peak minute CPU is 79.44% against an 80% cap. Next are actual-deployment browser recovery, recipient delivery and
off-host supervision qualification, independent review and the 30-day pilot. The controlled-
backend power-cut and upgrade/rollback repetition now passes as recorded above.
M4 remains open.
[Operational evidence and candidate boundaries](docs/M4-IDENTITY-OPERATIONS.md).

Planning began on 2 November 2026. Current implementation and release boundaries
are described in README.md and ARCHITECTURE.md. The maintainer finalized
Apache-2.0 and published the project as Jiro on 7 November 2026. Historical
qualification records retain their original OpenWAF binary identities.

M4 follow-up on 7 November 2026. The latest completed guarded endurance run
preserves file and event integrity while failing schedule, sampling and
same-source browser gates. Fixed browser scheduling, independently checked
timestamps and a required no-abuse baseline address measurement quality.
Heavy contention on the current Windows host remains an observed constraint.
Repeat the finalized harness on a host with headroom, then repeat the selected
Jiro package's deployment-sensitive gates before the business pilot.
[Findings and retained evidence](docs/M4-NAT-ABUSE.md).

M4 follow-up on 8 November 2026. A transient empty-outbox read failure now
recovers export health without inventing receiver contact. The two-MiB burst
fails the legitimate baseline and is rejected for the current workload. The
new Jiro candidate passes its three-MiB baseline, then fails the first longer
ERP phase on latency, sampling and one ingest acknowledgement timeout. Exact
file/event reconciliation succeeds. Resolve that tail and repeat the complete
endurance sequence before advancing the qualification or pilot gates.

The local WSL2 follow-up uses the same binary and verified business-fixture
snapshot under a four-CPU/four-GiB service-slice allocation. Its short external
abuse screen passes acknowledgement, native sampling and browser gates, with
independent delivery/file reconciliation and negative-proof testing. Retain this
profile separately from the earlier VirtualBox measurements. Shared-source
upload contention remains open. [Local profile](docs/M4-NAT-ABUSE.md).

The subsequent full local sequence completes all four five-minute phases.
External-source endurance passes every gate, with 19,087 reconciled requests,
136 exact files, zero ingest timeouts and a 1.019-second maximum native gap.
Shared-source upload contention remains failed. Retain the original VirtualBox
delay as unresolved in its own profile. Close the remaining shared-source,
deployment, independent-review and pilot gates before declaring M4 complete.

A subsequent upload-route reservation candidate passes the complete local WSL2
sequence, including the five-minute shared-source phase. Independent checks
verify 19,503 requests, all 178 uploads and 6,029 security occurrences, with zero
ingest timeouts, queue loss, write failures or export failures. Maximum native
gap is 1.020 seconds and one-minute CPU 64.30% under the original
80% gate. The workload-specific profile uses 192 KiB/s and 5 MiB aggregate
client body credit, with 160 KiB/s and 4 MiB reserved for the exact ERP upload
route. Same-route abuse still shares that allocation. This closes the retained
cross-route shared-NAT workload failure for the measured service-slice profile.
M4 remains open for selected-deployment repetition, independent review and the
reviewed thirty-day business pilot. The original VirtualBox delay remains
unresolved in its own profile. [Current candidate](docs/M4-CURRENT-CANDIDATE.md).

First implementation update: schema-1 application identity, scoped query/body-field exceptions with expiry, durable policy revisions, comparison/rollback UI, single-writer leases and offline policy compilation are implemented. A separate Caddy compatibility lab now exercises 48 focused cases with identical CRS files. See [the security contract](docs/SECURITY_CONTRACT.md), [edge decision](docs/adr/0001-edge-connector.md), and [history decision](docs/adr/0002-policy-history.md). This is progress on M0/M1, not completion of the production gates. The next increment adds all 5,193 CRS cases with explicit platform expectations, process admission/buffer/connection limits, and bounded durable SQLite security events. See docs/REGRESSION-AND-OPERATING-LIMITS.md for raw differences and limitations. Focused HTTP/2, streaming, WebSocket, shutdown and process-crash recovery checks now pass on Windows and Linux. A bounded mixed-load probe records CPU, memory, rejection and event-loss evidence. See docs/PROTOCOL-AND-RECOVERY.md. Acknowledged group commits, counted overload summaries, a durable export outbox/reference collector and mixed-load/outage/restart soak tooling are now implemented; see docs/EVENT-DELIVERY.md for evidence and bounds. Verified offline recovery sets, coordinated sender/receiver checkpoint checks, guarded upgrade rehearsals and prepared rollback tooling are now implemented; see docs/BACKUP-RESTORE-UPGRADES.md. Multi-hour/days-long sizing, power-loss, live deployment and exhaustive protocol qualification remain open.

Health and monitoring update. Authenticated health and Prometheus endpoints now expose readiness, inspection mode, resource admission, write failures and export backlog using cached state. Collector/storage degradation stays visible independently of traffic readiness. See [monitoring](docs/MONITORING.md).

Appliance operations update. A Linux systemd package, file-backed credentials, validated certificate-file renewal with expiry warnings, and a separate bounded administration journal are implemented. The console exposes certificate reload/status and recent audit activity. Backup and candidate qualification preserve the journal. Certificate issuance uses an external provider, and audit archival is an explicit stopped-service procedure. Independent acknowledged audit export and byte-preserving offline replay are now implemented. Additional distribution/arm64 qualification, automated certificate issuance, sustained sizing and representative pilots remain M2/M4 work. [Linux operations](docs/LINUX-OPERATIONS.md), [Audit export](docs/AUDIT-EXPORT.md)

M4 application qualification update, 4 November 2026: the expanded isolated DVWA/WordPress/Keycloak suite passed 22 attack, benign-workflow, tuning, identity/lifecycle and monitoring cases. Real signing-key rotation, session expiry, account disable and provider outage/recovery passed. The bounded pilot collector and systemd templates are prepared. Actual pilot identity/TLS/factor recovery configuration, deployment-specific sizing, the reviewed 30-day business window and independent security review remain open. No business pilot has started. [Qualification](docs/M4-QUALIFICATION.md), [Pilot procedure](docs/PILOT.md)

## 1. Product outcome and starting assumptions

Local traffic and access update. Schema-2 applications now support bounded application/client token buckets, fixed concurrency/body-buffer shares and client concurrency caps. Durable local accounts provide administrator, operator and viewer roles with versioned session revocation and named audit actors. Roles default to deployment-wide access, explicit application assignments restrict operators/viewers, and the bootstrap token retains full recovery authority. Account-aware recovery and historical traffic-control capability checks are implemented. Scoped automation credentials and opt-in authenticator MFA are implemented. Configurable administrator MFA enforcement and account/token application assignments are implemented. External identity and sustained pilot qualification remain open. [Traffic and access contract](docs/TRAFFIC-AND-ACCESS.md)

Progress assessment on 4 November 2026 closes M3 for the scoped Linux amd64 profile. Business controls include bounded upstream pools, trusted-proxy identity, application/client rate and admission controls, accounts/RBAC, application assignments, scoped automation tokens, TOTP enforcement, passkeys, optional OIDC and pinned rule-update qualification. The completed build passed the full CRS corpus, permission/traffic/browser tests, the Linux race suite and native Ubuntu 24.04 two-hour sizing at 25 requests/second with three abrupt guest interruptions and actual r2/r6 upgrade/rollback. Ubuntu 22.04 covers functional compatibility. M4 now requires representative real applications and identity-provider/authenticator configurations, measured deployment capacity, the 30-day pilot and independent review. ARM64 remains experimental, and physical host/controller power loss remains outside the qualified guest profile. [M3 completion](docs/M3-COMPLETION.md), [M2 qualification](docs/M2-QUALIFICATION.md), [ARM64 criteria](docs/ARM64-QUALIFICATION.md)

Build a self-hosted application-security gateway that a small IT team can install, understand, tune, update, and recover. Its primary job is to reduce common application attacks while preserving legitimate business activity. An understandable event, a narrowly scoped exception, and a reliable rollback are core security features.

Initial customer model: a single organization, approximately 5–25 web applications or APIs, 1–5 administrators, a Linux VM or container deployment, and ordinary HTTP/HTTPS workloads. These are planning assumptions to validate with pilot users. Company size is not a capacity measurement; request size, concurrency, inspection settings, streaming, and backend behavior determine sizing.

Production target: Linux amd64 and arm64. Windows remains a supported development/demo environment until service installation, credential storage, filesystem behavior, and operational recovery have their own Windows qualification. A Kubernetes deployment is optional later.

Supported traffic must be documented explicitly: HTTP/1.1 and HTTP/2, HTML sites, REST/JSON, XML, URL-encoded forms, multipart uploads, and ordinary TLS termination. WebSocket handshake inspection and SSE passthrough must have explicit limits; WebSocket message inspection, semantic GraphQL protection, gRPC body inspection, and HTTP/3 are separate work.

The product cannot substitute for application authorization, secure application code, patching, database controls, endpoint protection, or upstream volumetric DDoS protection.

## 2. First action: establish a testable security contract

Write a short threat model and a supported-traffic contract before expanding features. Identify the public listener, backend network, administrator, external identity provider, certificate store, event store, update source, and optional threat feeds as distinct trust boundaries.

Record these invariants as executable tests:

1. Every supported protected request follows the policy selected for its listener/hostname; unknown hosts do not accidentally expose another application.
2. Rejected request bodies never reach the backend. Accepted bodies and request semantics are preserved.
3. The proxy, Coraza, and backend interpret framing and encoding consistently. Ambiguity is rejected rather than normalized independently by several layers.
4. Forwarded identity is accepted only from configured proxy networks. A client cannot set its own trusted identity headers.
5. A rejected or interrupted configuration update leaves a usable last-known-good policy. The UI distinguishes persisted, validated, deployed, and actually active revisions.
6. Loss of the control service, dashboard, event collector, or external feed cannot silently disable inspection.
7. Memory, body buffering, temporary files, inspection concurrency, queues, and disk use have enforced bounds.
8. Events identify the effective policy and rule versions, and sensitive data capture is deliberate and limited.
9. A restorable backup exists before migrations or upgrades; rollback is tested against the exact supported release path.

Then review the current connector and administration code against this contract. The recent 815-request exercise is useful, but its 25 attack samples do not establish a general detection rate. Investigate the shell-command sample that passed PL1: reproduce it, determine the relevant CRS rule/paranoia behavior, compare with a reference connector, and decide whether it is an upstream coverage issue or a justified application-specific policy. Do not add a sample-specific regex merely to improve the score.

## 3. Architecture decision: reuse a mature edge implementation

Keep Go, Coraza, and the real CRS. OpenWAF should own the application/policy model, configuration workflow, administration, evidence, and operating experience.

Evaluate Caddy with the maintained Coraza Caddy integration as the preferred edge foundation. Caddy provides existing TLS automation and reverse-proxy mechanisms; the Coraza module provides an existing integration path. Their suitability for our exact body handling, policy isolation, event access, reloads, and failure semantics must be tested. References: [Caddy reverse proxy](https://caddyserver.com/docs/caddyfile/directives/reverse_proxy), [automatic HTTPS](https://caddyserver.com/docs/automatic-https), [configuration API](https://caddyserver.com/docs/api), [Coraza Caddy module](https://github.com/corazawaf/coraza-caddy).

Time-box a comparison during the first milestone. Run the same protocol, body, CRS, cancellation, response, reload, and resource tests through the current connector and the candidate integration. Choose Caddy if it meets the contract and gives us a maintainable policy/event boundary. Otherwise retain the Go connector with a documented reason and an explicit connector test/maintenance commitment. This is one decision checkpoint, not two permanent production backends.

Target layout:

```mermaid
flowchart LR
    Client[Internet clients] --> Edge[TLS, host routing and connection limits]
    Edge --> Policy[Application policy and rate limits]
    Policy --> Inspect[Coraza and pinned OWASP CRS]
    Inspect --> Backend[Private application backends]
    Inspect --> Response[Optional response inspection]
    Admin[Administrator via management network] --> Control[OpenWAF console and API]
    Control --> Store[Policy history and administration audit]
    Control --> Compiler[Validate, compile, preview and deploy]
    Compiler --> Inspect
    Inspect -. bounded event channel .-> Events[Security event storage and export]
    Edge -. metrics .-> Metrics[Monitoring]
```

The inspection and proxy path is the data plane. Policy editing and administration are the control plane. Initially enforce clean module boundaries; before the business-ready release, use independently supervised processes so a dashboard failure does not stop traffic. Keep distribution simple: one installer or Compose bundle, with a small number of well-defined services. Do not introduce a microservice framework.

The data plane consumes immutable, versioned policy snapshots and retains the last-known-good snapshot. It should not synchronously query a configuration database, OIDC provider, or remote reputation service for each request. Any Caddy administration endpoint remains private to the controller, never exposed as an alternative public management API.

## 4. Integration policy

| Component | Proposed use | Boundary |
|---|---|---|
| OWASP Coraza | Primary inspection engine | Pin versions; upstream fixes where possible; no second handwritten engine |
| OWASP CRS and official application plugins | Generic protection and appropriate application tuning | Retain upstream files; generate local exceptions separately; review plugins individually |
| Caddy + Coraza connector | Preferred candidate for TLS, routing and edge behavior | Architecture gate before adoption; one supported edge implementation |
| SQLite | Initial policy/history/admin data and bounded local event indexes | Separate configuration and security-event workloads; local storage only; migrations and backup tests |
| Prometheus | Optional metrics integration | Bounded labels; no raw URL, IP, or user-value labels |
| Structured JSON/syslog export | Integration with existing logging/SIEM | Redaction, bounded queues, backpressure/drop counters, retry limits |
| OpenTelemetry | Optional later tracing | Follow HTTP conventions; sample and redact |
| OIDC using an established Go implementation | Later SSO and identity-provider MFA | Validate issuer/audience/nonce/state and sessions; preserve a controlled recovery account |
| Maintained local rate-limit implementation | Baseline application/route/IP limits | Cap key cardinality; distinguish trustable identities; test shared NAT behavior |
| Valkey or equivalent | Optional shared limits/state when multiple nodes require it | Not an installation dependency for the first single-node release; define outage semantics |
| CrowdSec | Optional later reputation/behavior adapter | Opt-in; bounded local cache, freshness/expiry, privacy, observable decisions and outages |

SQLite supports a simple embedded deployment, but its concurrency and WAL behavior need explicit evaluation. Do not place a shared SQLite WAL database on network storage for multiple WAF nodes. A future central control service may use PostgreSQL if measured needs justify it. Sources: [SQLite deployment guidance](https://www.sqlite.org/whentouse.html), [WAL](https://www.sqlite.org/wal.html).

External integrations must declare capabilities, timeout budgets, data shared, license, owner, version, and failure behavior. They must be optional unless fundamental to the supported architecture. Public feed outages must not turn inspection off.

## 5. Application and policy model

Replace the current single global policy with explicit objects:

- Listener: address, port, protocol/TLS settings, certificate binding, and management/public separation.
- Application: ID, name, allowed hostnames, listener bindings, path routing, owner and enabled status.
- Upstream pool: destinations, TLS verification/SNI, timeouts, health checks and load-balancing policy. Retry behavior must account for method safety and whether a request body can be replayed.
- Security policy: engine mode, CRS version, paranoia level, anomaly thresholds, request/response handling, upload budgets and route overrides.
- Rule exception: application, route/method/content-type scope, exact variable/parameter, rule ID, reason, owner, creation time, expiry and review status.
- Custom rule: supported structured actions plus an expert SecLang editor, namespaced IDs, test fixtures and version history.
- Rate policy: scope, keys, sustained rate, burst, duration, response, logging and node-local/distributed semantics.
- Deployment: draft/validated/staged/active/failed status, policy hash, node acknowledgments, actor, revision and rollback target.

Generate Coraza configuration from typed policy objects. The expert editor must not become an unrestricted path to filesystem directives or arbitrary runtime control. OpenWAF-generated conditional exclusions may use capabilities that are unavailable to arbitrary editor input; test the generated scope precisely.

Policy workflow: edit draft → validate → show human-readable diff and impact → replay approved fixtures/shadow evaluation → stage → activate → verify node revision → monitor → roll back if needed. A compiler success alone does not prove a safe policy. Shadow evaluation must be sampled and bounded; never replay production POSTs to a live backend to preview a policy.

## 6. False-positive management is the first major product feature

The initial tests show the tradeoff: PL1 allowed all 25 ordinary fixtures and blocked 24/25 attack fixtures; higher levels caught more but blocked increasing amounts of legitimate input. These figures apply only to that small corpus. PL4 must not be presented as a universal recommended setting.

Default new installations to a short, explicit detection/onboarding period, then offer a clear promotion to enforcement after owner review. The current enforcing default can remain for the isolated lab, but production onboarding must make its mode and consequences visible. Do not leave an installation in indefinite observation without reminders.

The event-to-exception workflow should show matched rule, variable, score contribution, application, effective revision, whether the request actually reached the backend, and safe redacted evidence. An administrator should be able to allow one legitimate field on one route while keeping the rule active elsewhere.

Example: accept formatted customer feedback in POST /feedback's `message` field, while keeping SQLi and unrelated XSS checks on the rest of the application. If the application accepts active JavaScript as content, that is a separate explicit trust decision. The WAF cannot determine whether arbitrary submitted code is safe for the application to execute or render.

Suggested exceptions require evidence, a reason, optional expiry, human acceptance, and a regression fixture. Repeated attacks are not evidence of legitimate behavior. Suggestions must never activate automatically. Source: [CRS false positives and tuning](https://coreruleset.org/docs/2-how-crs-works/2-3-false-positives-and-tuning/).

## 7. Dashboard designed around operating tasks

Use a typed frontend, preferably TypeScript + React + a small maintained accessible component library, with an explicit design system for tables, forms, status, navigation, errors and keyboard access. A build step is acceptable; the compiled assets remain embedded for distribution. Framework selection is a maintainability decision and must include a short dependency/license review. Preserve the existing visual direction while replacing fragile page-state logic incrementally.

Primary screens:

| Screen | Required task |
|---|---|
| Overview | Separate attacks, application errors, inspection failures, rate limits, uninspected traffic and service health |
| Applications | Configure hosts, upstreams, TLS, route overrides and meaningful health status |
| Policies | Compare drafts with deployed policy; inspect inheritance and node status |
| Security events | Filter and investigate an event; understand why and where it was stopped |
| Exceptions | Create a narrow exception; preview its scope; assign ownership and expiry |
| Rate limits | Configure bursts and keys; distinguish rate decisions from WAF rule decisions |
| Certificates | See provisioning, renewal failures, expiry and private-key storage status |
| Operations | Backups, restore, upgrades, rollback, disk/queue use and diagnostic export |
| Administration | Accounts, roles, sessions, tokens, SSO, API credentials and audit trail |

Every control must have a functioning backend, a documented scope, validation, persistence, an audit entry, and a test. Never label an unprobed backend healthy. Clearly distinguish configured, active and observed state. An event is not necessarily an attack, and an HTTP 403 is not necessarily a WAF decision.

## 8. Reliable operation and security of the WAF itself

Run as an unprivileged service with a read-only installation and narrowly writable data directories. Close direct public access to backend applications, or the WAF can simply be bypassed. Admin access uses a management network/VPN with HTTPS. Secure browser sessions, CSRF protection, role checks, OIDC support and credential rotation are part of the product, not an external assumption.

Start with administrator, policy editor and read-only roles. Separate short-lived browser sessions from revocable, scoped API tokens. Bootstrap credentials should be one-time where possible; avoid routinely printing a persistent administrative secret. Keep a documented local recovery process with its own audit record. Credentials and certificate private keys require real filesystem permissions; do not put the encryption key next to encrypted data and call that protection.

Enforce route/body limits and a total buffering/concurrency budget. One hundred concurrent 10 MiB request buffers already consume about 1 GiB before overhead or any second copy. Use appropriately bounded memory/disk spooling, cancellation, cleanup and overload rejection. Establish separate budgets for request inspection, response inspection, event writing and policy compilation.

Response inspection needs an explicit compatibility matrix: MIME eligibility, compression/decompression and expansion limits, response length/integrity headers, HEAD, 204/304, upgrades, ranges, streaming and cancellation. Record skipped inspection reasons. Apply business-appropriate behavior by route; a payment API and an SSE endpoint need different policies.

Make failure behavior explicit:

| Failure | Required behavior |
|---|---|
| Invalid new policy | Retain active revision and report the error |
| Control process stopped | Data plane continues with last-known-good policy |
| Corrupt/missing policy on fresh boot | Stay unready; do not silently start an unprotected proxy |
| Backend unavailable | Bounded timeout and clear gateway error; no unsafe blanket retries |
| Inspection failure or overload | Reject according to the documented policy; no hidden bypass |
| Event disk full | Enforce retention/quotas, raise alarms, apply documented event loss/backpressure behavior |
| Threat feed unavailable | Continue core inspection; use only defined unexpired cached decisions |
| Certificate renewal failure | Alert in advance; retain valid certificate; never silently downgrade to plain HTTP |
| Rate-state store unavailable | Use the explicit local fallback or reject policy selected for that application |

Separate a durable administration audit from the high-volume security event stream. Store event metadata by default; redact authentication headers, cookies, tokens and sensitive values. Bound and time-limit any diagnostic payload capture. Support retention by both age and bytes. An attacker must not fill the disk merely by generating logs. A local audit log is not tamper-proof against a compromised host; offer forwarding to an independent collector.

## 9. Test and release strategy

Use a layered test program with saved results:

1. Deterministic unit and integration tests for policy compilation, activation, exception scope, identity, body handling, tokens, sessions and storage migrations.
2. Real-listener tests for HTTP framing, duplicate headers, lengths/transfer encoding, malformed multipart/JSON/XML, encoded inputs, content encodings, chunked traffic and disconnects. Test HTTP/2 conversions and supported upgrade/streaming paths.
3. The full applicable upstream CRS regression corpus through go-ftw against the actual OpenWAF connector. Pin corpus and engine versions together; document skips/expected differences. Coraza unit tests passing is not enough.
4. Differential tests against an established Coraza connector and, where useful, ModSecurity/CRS. Investigate semantic differences; another engine's verdict is evidence, not an automatic oracle.
5. A labeled benign corpus built from sanitized real application workflows. Synthetic examples complement it. Track request-level false blocks, rule-specific false alerts, endpoint/workflow coverage and customer impact separately.
6. Fuzzing, Linux race-detector runs, security/dependency scans, management API security tests and browser/accessibility tests.
7. Fault injection: full disk, slow disk, event collector outage, expired certificates, denied backend TLS, dead upstream, process kills, interrupted migrations, lost control link, corrupt config and failed rollback.
8. Performance tests against a no-WAF baseline, with hardware, Go version, CRS version, response sizes, TLS, paranoia and concurrency disclosed. Measure latency added by inspection, sustainable throughput, CPU, peak memory, temporary storage, queue depth and overload behavior. Run attack-heavy and large-upload workloads separately.

Candidate capacity target for sizing work: qualify a named 4-vCPU/8-GiB Linux reference host at around 1,000 requests/second for a documented small-body PL1 workload, with added p95 latency initially targeted below 10 ms. These are proposed engineering targets to confirm after baseline measurement, not a present product claim. Independently characterize uploads, response inspection, long-lived connections and attack-heavy traffic. Do not derive capacity from the 500-request smoke check.

For a pilot, start with representative apps and low-risk traffic in detection mode, review exceptions, enable enforcement in stages, and exercise rollback. A proposed gate is 30 consecutive days of pilot operation without unexplained traffic loss, plus a successful backup restore and upgrade/rollback drill. Security events require review throughout that period; elapsed time alone is not a pass.

Sources: [go-ftw](https://github.com/coreruleset/go-ftw), [Go fuzzing](https://go.dev/doc/security/fuzz/), [Go vulnerability management](https://go.dev/doc/security/vuln/), [OWASP ASVS](https://asvs.owasp.org/), [ZAP API scans](https://www.zaproxy.org/docs/docker/api-scan/). HTTP interpretation follows the relevant [HTTP semantics](https://www.rfc-editor.org/rfc/rfc9110), [HTTP/1.1](https://www.rfc-editor.org/rfc/rfc9112), and [HTTP/2](https://www.rfc-editor.org/rfc/rfc9113) standards, including current updates and errata.

## 10. Milestones with exit criteria

Effort estimates assume one or two experienced maintainers and access to independent review. They are planning ranges, not delivery promises. Milestones can overlap, but acceptance gates cannot be skipped.

| Milestone | Indicative effort | Main deliverables | Exit criterion |
|---|---|---|---|
| M0: security contract | 1–2 weeks | Threat model, supported traffic, honest feature matrix, edge comparison, reference corpus | Architecture decision recorded; connector invariants and reproducible failures captured |
| M1: dependable policy | 3–5 weeks | Application model, durable revisions, exact exception scopes, draft/activate/rollback, deployment acknowledgment | A narrow exception fixes its legitimate fixture without weakening other routes; failed updates preserve service |
| M2: operable Linux amd64 appliance | 4–6 weeks | Durable bounded events/admin audit, backup/restore, amd64 Linux deployment, health/metrics, certificate lifecycle, frontend workflows | An operator can install, diagnose, restore and upgrade using the documented procedure, with measured process-level sizing and abrupt-VM-interruption evidence |
| M3: business controls | 4–8 weeks | Multiple applications/upstreams, trusted-proxy identity, scoped rate limits, accounts/RBAC, SSO option, API tokens, rule-update pipeline | App isolation and permission tests pass; representative workflows work under enforcement. Closed for the scoped Linux amd64 profile on 4 November 2026. [Evidence](docs/M3-COMPLETION.md) |
| M4: qualified pilot | 6–10 weeks | Full applicable regressions, fault/resource tests, documented performance, pilot tuning and independent review | Pilot exit criteria met; relevant release-blocking security/reliability findings resolved |
| M5: business-ready 1.0 | Gate-based | Reproducible signed builds, support policy, recovery documentation, tested upgrades and published limitations | All readiness criteria below have recorded evidence |

A sensible expectation for a dependable first business release is roughly 6–12 months of sustained work and real pilot feedback, depending on staffing and defects found. A controlled pilot may be possible earlier after M1/M2, if its risk and scope are acceptable. AI-assisted coding speeds implementation; protocol validation, operational observation and independent review still determine the schedule.

## 10.1 M4 execution and evidence gates

The following is the ordered M4 queue. It expands the existing qualification milestone; feature count does not close these gates.

Capacity update on 4 November 2026: the first native colocated one-vCPU reference profile passed five-request/second five/ten-minute schedules and separate large-body, admission, backend-fault and receiver-outage checks. All 5,342 gateway requests and 1,246 records / 1,289 occurrences reconciled, including independent verification of captured databases. Ten and 25 requests/second encountered configured admission refusals. Subsequent profiling identifies regex CPU cost and a conservative downstream optimization with a 6.4x reduction in the targeted 900-KiB sample. CPU-heavy competition includes an intentionally expensive Unicode fallback and a tested one-slot admission policy; hard CPU isolation is not established. The next gates are independent patch review and qualification against the selected deployment's workload, body/admission limits and headroom budgets. [CPU evidence and limits](docs/M4-CPU-QUALIFICATION.md), [capacity results](docs/M4-CAPACITY-RESULTS.md), [findings](docs/M4-FINDINGS.md)

1. **Representative applications:** retain pinned DVWA direct-exploit/WAF-block pairs, WordPress benign workflows and narrow tuning with paired negative checks. The owner selected PrestaShop and Dolibarr first, then ERPNext for stack diversity. Nineteen Dolibarr and eight PrestaShop cases now pass on the Host-preservation candidate, including native CSV import/multipart, contacts/validated orders, reader/CSRF controls, cart removal/re-addition and committed checkout state. Wider roles/CSRF, native export, storefront/back-office workflows and the actual pilot workload remain open. [Application matrix](docs/M4-BUSINESS-APPLICATIONS.md), [exact-build evidence](docs/M4-BUSINESS-RESULTS.md)
2. **Identity lifecycle and failure:** exercise real Keycloak signing-key rotation with changed signing key IDs, provider outage/recovery, bounded session expiry, disabled provider/local accounts, local session revocation and administrator recovery. Core rotation/expiry/disable/outage checks passed in the isolated lab. The pilot's actual TLS/client configuration and administrator factor recovery remain open. Record existing-session behavior explicitly. Keep synthetic malformed-token/issuer/audience/nonce regressions alongside real-provider evidence. Tests must restore changed provider settings and preserve failed reports.
3. **Deployment capacity:** measure mixed benign/attack traffic, representative bodies/uploads, concurrency, slow backends, overload fairness and event/export health. Include CPU-heavy competition and conservative-optimization fallback inputs. Review the downstream Coraza patch independently and keep its provenance/update discipline explicit. Publish hardware, policy, workload, latency distribution, CPU/RSS, rejection/error rates and event reconciliation. Identify a supported operating envelope with headroom; gateway-only M3 figures do not size colocated applications. Select smaller body/admission limits or separate CPU/process allocations when abuse requirements demand them, then run deployment endurance.

   The first actual business profiles now pass separately at five requests/second
   for ten minutes each on the one-vCPU/4-GiB VM. All 6,960 protected requests
   reconcile, with zero unexpected verdicts/network/generator errors or event
   loss/pending delivery. Dolibarr includes real edits/uploads; PrestaShop covers
   storefront reads. Native sampling uses guest monotonic brackets; CPU gating
   takes the higher guest-busy/component reading because virtualized counters
   disagree. The newer boundary/replay candidate additionally passes near-limit
   native/API uploads, 32-client bursts and joint ERP/storefront admission tests.
   Its 700-KiB-upload profile now passes for thirty minutes at 0.25 ERP +
   1 storefront request/second: all 2,250 endurance requests and all six
   five-minute windows pass; the full 2,888-request suite reconciles. Wide
   admission of large Unicode probes causes eight client timeouts and remains
   failed. Separate one-slot/body/rate screens reconcile 1,364 requests and
   911 security occurrences. One slot preserves storefront latency but
   saturates CPU; the stricter 64-KiB/one-request-per-second profile rejects
   larger legitimate uploads. Longer hostile-load endurance, reverse/joint
   attacks, authenticated commerce writes, customer host/workload accounting
   and final-package operational repetition remain open.
   [Extended evidence and limits](docs/M4-JOINT-ENDURANCE-ABUSE.md),
   [earlier single-product profiles](docs/M4-BUSINESS-CAPACITY.md)
   **6 November abuse gate:** retained ten-minute reverse-abuse failures show
   legitimate 503s despite acceptable aggregate p95. Opt-in bounded admission
   waiting is implemented on a distinct candidate; one- and two-vCPU varied-CSV
   screens still fail, and a two-vCPU admitted probe has an upstream EOF. Require
   zero legitimate refusals, exact 700-KiB round trips, per-phase/window latency,
   source identity and durable-event accounting. Qualify hardware/concurrency
   changes separately; keep the multi-address exhaustion boundary explicit.
   [Sustained fairness evidence](docs/M4-SUSTAINED-FAIRNESS.md)
   Follow-up finds and regression-fixes partial writes on idle reused upstream
   sockets and stale exporter health after a verified checkpoint commits late.
   Four-slot/two-client concurrency still fails simultaneous-abuse latency.
   The per-client outstanding buffer budget now passes the four-vCPU/4-GiB
   thirty-minute directional/simultaneous schedule with 93 successful file
   workflows and all six windows within budget. All 6,640 security occurrences
   independently reconcile. The two-peer held-request case exhausts application
   slots and records two legitimate 503s with full reclamation. Full browser/
   shared-NAT load and the actual host/workload remain deployment gates. The
   [browser/NAT harness](docs/M4-BROWSER-NAT.md) compares full asset bursts,
   four authenticated users and parallel large-file API workflows using
   separate peers and one shared TCP peer. Higher NAT-oriented limits require
   fresh abuse qualification before adoption. The full-browser reference
   exposes and regression-fixes a completed-body deadline leaking into slow
   upstream handling. Candidate `20031ed996b3` passes both full platform suites
   and all 5,193 CRS cases each, plus focused Linux race checks. The strict
   API-abuse limits reject normal browser asset bursts even with separate
   addresses. The reference and four-wave higher-limit NAT screen now pass,
   with 1,201 requests, seventeen files and 339 occurrences independently
   verified. Twelve false claims are rejected. Shared-source browser/abuse
   endurance on those higher limits remains open. Keep the workload envelopes
   distinct. Follow-up abuse testing rejects the initial higher-limit profile
   and the two-core service-quota experiment. Optional body-byte admission
   budgets now preserve asset request-rate headroom while bounding large-body
   volume, with both full platform/CRS pipelines, race and console checks.
   Individual ERP/storefront abuse screens pass; combined and same-source
   pressure require further qualification. Ambiguous upstream mutation failures
   now receive native file reconciliation in the harness.
   [NAT abuse and endurance](docs/M4-NAT-ABUSE.md),
   [body-byte controls](docs/CLIENT-BODY-RATE.md). One
   boundary boot stall is retained with its successful same-allocation retry.
   [Client buffer sizing](docs/CLIENT-BUFFER-BUDGET.md),
   [idle-reuse trace](docs/M4-UPSTREAM-IDLE.md),
   [export health](docs/M4-EXPORT-HEALTH-RECOVERY.md)


4. **Pilot entry and operational rehearsal:** choose a continuously available host, application owner, daily reviewer and alert recipient; verify TLS, backend bypass prevention, least-privilege monitoring, credential renewal, privacy/retention, alerts, backup restore and the deployed-artifact upgrade/rollback pair. Confirm rollback triggers and incident ownership before starting the clock.

   M4-DUR-001 remains an explicit release gate: current event-store/collector
   source now requires DELETE/EXTRA with effective-setting verification on every
   physical connection, preserving timeout/cache/page limits across replacement.
   Historical DELETE/FULL process-kill tests do not establish last-commit
   retention across power loss. Qualify the changed package's recovery,
   acknowledgements, storage bounds and full endurance sequence; separately
   qualify power-loss behavior for deployment storage. Do not promote a
   component benchmark or a process-kill test into a power-cut guarantee.
   [Delivery contract](docs/EVENT-DELIVERY.md), [findings](docs/M4-FINDINGS.md).
   The per-connection correction now has a distinct candidate with both full
   platform suites/vet, both 5,193-case CRS runs and a passing four-phase
   integrated I/O diagnostic. The exact prior/new package drill now passes as
   detailed below. Extended endurance remains required before selection;
   earlier failures stay open. [Connection policy evidence](docs/M4-CONNECTION-POLICY.md).
   The exact prior/new operational pair now passes, including three active-
   journal VM interruptions and replacement-directory authentication recovery.
   The extended repeat on the new candidate fails joint drain with two ACK
   timeouts and a 7.735-second commit; the shared-source phase does not run.
   All captured security occurrences reconcile, but the latency gate remains
   open. Next validate a bounded crash-safe commit correction in a focused
   screen before another full attempt. [Retained result](docs/M4-PACKAGE-PAIR-RECOVERY.md).
   The targeted comparison retains current durability and bounds. PERSIST has
   no observed normalized sync-count advantage and is not adopted. A small
   DELETE/exclusive probe reduces syncs but prevents separate live SQLite
   readers; pipeline/recovery compatibility is the next gate before a new
   WAF candidate. [Journal experiment](docs/M4-JOURNAL-EXPERIMENT.md).

   The corrected candidate's actual M3-r7 upgrade/rollback, three guest interruptions and replacement-directory restore with copied TLS/authentication assets now pass. The current candidate additionally passes restoration into a separate clean Ubuntu 24.04 amd64 OS with WAF/receiver state, factors, verified TLS traffic and controlled backends. Business-database recovery and the actual pilot's deployed alert/recovery configuration remain open. [Scoped recovery evidence](docs/M4-RECOVERY-REHEARSAL.md), [fresh-host drill](docs/M4-FRESH-HOST-RECOVERY.md)

   The newer Host-preservation candidate also passes its actual previous-candidate
   upgrade/rollback, three interrupted writes, same-VM replacement and a 30-minute
   WordPress/DVWA reference phase. Its verified-TLS H1/H2/resumption repeat and
   fresh 22-case application/Keycloak suite now pass too. Business capacity,
   customer configuration/factor recovery, business-database recovery, alerts and the
   actual pilot remain open. [Current candidate ledger](docs/M4-CURRENT-CANDIDATE.md)

   Deployed alert qualification now passes 14 systemd-service cases with 12
   acknowledged failure/recovery transitions. Invalid certificate reload,
   unresponsive event/audit receivers, real ENOSPC in an isolated 16-MiB filesystem,
   unreadable evidence and an actual 182-second sampling pause are detected.
   Exact-ID webhook acknowledgement, restart/retry and receiver deduplication
   pass. One deliberately unacknowledged full-disk event write is explicitly
   counted; committed records reconcile. The actual recipient notification,
   timer scheduling and independent watchdog supervision remain deployment
   gates. [Alert transport, evidence and limits](docs/PILOT-ALERTS.md)
   The upload-reservation candidate now passes coordinated cold business recovery
   into isolated containers and WAF directories in the owned WSL2 lab. Both
   business schemas and row sets, installed applications, document/custom volumes,
   WAF history, journal and credentials verify. Eight real browser sessions and
   eight upload round trips pass; original events survive and new delivery
   reconciles. Exact volume ownership and database/executable readiness now have
   dedicated regressions. This closes the controlled local business-data restore
   drill. Fresh-host/current-package repetition, customer TLS/factor recovery,
   deployed alerts, independent review and the actual pilot remain open.
   [Business recovery qualification](docs/M4-BUSINESS-RECOVERY.md)

   **9 November current-package repetition** passes three abrupt power cuts,
   replacement restore and upgrade/rollback. A new stock Ubuntu 24.04 OS restores
   the selected WAF executable, application TLS assets, enrolled administrator
   factors, policy/history, eighteen final security records and 151 final audit
   records. Fifteen alert cases pass on that target, including the shipped
   systemd timers and missing-sample delivery with the sampler stopped. Fourteen
   alert transitions acknowledge. The fixture ownership guard now recognizes
   both owned layouts with exact service identities and six regressions.
   A subsequent coordinated business repetition passes on a different stock
   Ubuntu VM with the source WSL2 distro stopped. Both database schemas/row sets,
   application images, document/custom volumes and Jiro restore from the cold
   checkpoint. All 182 existing files and four new upload round trips verify.
   Four browser sessions and 164 requests pass, with all four security records
   reconciled and zero storage/delivery failures. Ten false claims reject.
   This closes the controlled fresh-OS business recovery gate for the selected
   package. Next qualify actual deployment DNS/certificate/provider recovery,
   recipient notification and supervision of the watchdog itself. Independent
   review and the pilot remain open.
   [Business recovery proof](docs/M4-BUSINESS-RECOVERY.md)
   [Fresh-host proof](docs/M4-FRESH-HOST-RECOVERY.md),
   [alert proof](docs/PILOT-ALERTS.md)

5. **30 consecutive reviewed days:** collect bounded health/canary evidence and daily workflow/security-event reviews, investigate false blocks and unexplained passes, retain failures and restart the qualifying interval after blocking failures or coverage gaps. A synthetic month or short lab run does not satisfy elapsed observation.
6. **Independent review and M4 exit:** obtain independent review of protocol/connector behavior, management authorization, identity/session handling, policy generation, secret storage and upgrade/recovery. Resolve release-blocking findings, record accepted residual limitations and review all evidence with the operator before declaring M4 complete. M5 release signing, provenance and support ownership remain separate gates.

CPU follow-up completed for the local reference: the corrected package passes
full Windows/Linux CRS and all 22 application cases. Native original/corrected
competition verifies heavy payload integrity and independent event delivery;
deadline exhaustion no longer poisons backend health. A first optimized-engine
five/ten-minute reference passes with its distinct binary identity retained.
The next capacity gate is the chosen deployment's actual workload, body/admission
and headroom budgets plus endurance; independent patch review and the business
pilot remain open. Preserve free-space headroom and measurement-source snapshots
when repeating qualification. [Detailed evidence](docs/M4-CPU-QUALIFICATION.md)

Corrected-build endurance/transport follow-up: a 30-minute five-request/second
combined application phase passes with 190-ms p95, after baseline, five-minute
steady and fault checks. All 11,342 frontend requests and 2,746 records / 2,789
occurrences reconcile. Separate verified-TLS fresh/persistent HTTP/1.1 and HTTP/2
workloads pass, including multiplexing, resumption, body integrity and authority
isolation, with all 1,846 requests independently accounted. Sustained resource
budgets and complete monitoring coverage are now explicit gates. The initial
invalid test-CA fixture remains failed and retained. This closes the local
corrected-binary endurance/transport slice, not deployment sizing, independent
review or the 30-day pilot. [Evidence and limits](docs/M4-ENDURANCE-TRANSPORTS.md)

Current evidence and remaining work: [M4 qualification](docs/M4-QUALIFICATION.md). Measurement protocol: [Capacity qualification](docs/CAPACITY-QUALIFICATION.md). Retained limits and required follow-up: [M4 findings](docs/M4-FINDINGS.md), [capacity evidence](docs/M4-CAPACITY-RESULTS.md), [CPU study](docs/M4-CPU-QUALIFICATION.md). Targeted profiling and CPU-heavy competition are measured; the actual shared-host pilot profile still needs workload/headroom acceptance and endurance. Observation procedure: [Pilot](docs/PILOT.md). No business pilot has started.

## 11. First two-week work queue (historical starting plan)

1. Record target deployment, supported protocols, threat model, fail behavior, and performance measurement plan.
2. Turn the existing test corpus and findings into permanent regression fixtures; investigate the PL1 shell-command coverage observation.
3. Integrate a pinned go-ftw job against real listeners and publish initial pass/skip/failure accounting.
4. Run the Caddy/connector comparison and write an architecture decision with evidence.
5. Design a versioned policy schema for applications, routes, exceptions and revisions, with sample migrations and round-trip tests.
6. Implement the first application/path/parameter-scoped exception workflow, with paired allowed/blocked regression cases.
7. Specify durable policy history and activation/rollback acknowledgment before adding more console controls.
8. Prototype resource budgets and report memory behavior under concurrent large requests; capture the work required to avoid duplicate buffering.

Items 1–4 precede committing to a new edge implementation. Items 5–8 may extend into M1; they are an ordered queue, not an assertion that all fit into ten working days.

## 12. Longer-term product development

After M4 qualification, prioritize the policy testing and review workflow: explain
the triggering evidence, preview the exact policy change, replay approved benign
workflows and paired attack cases, expose untested scope, and retain approval,
ownership and rollback evidence. Evaluate success through operator accuracy and
time to a safely reviewed change.

Optional LLM assistance remains a deferred research direction, not a committed
feature or M4 exit requirement. Preserve complete core WAF operation without a
model, cloud service or GPU. Evaluate permission-scoped local retrieval of reviewed
cases before training model weights. Raw traffic and model-generated labels are
not automatically trusted training data. Any later fine-tuning proposal needs
explicit customer opt-in, data minimization, provenance, separate customer/access
boundaries, held-out and adversarial evaluation, versioned offline training and
reviewed promotion/rollback. Continuous collection of approved feedback does not
authorize continuous production weight updates or autonomous policy activation.

After the initial pilot, add API endpoint/method/content-type controls and optional bounded OpenAPI schema validation in observation-first mode. Schemas do not establish authorization. Build basic anti-automation from trusted rate/behavior signals, expiring server-verified challenges, and explicit exemptions for APIs, webhooks and accessibility needs. Do not use a client-side delay or a token handed out with the challenge as proof of human verification.

Later add optional CrowdSec integration, application-specific CRS plugins, mTLS upstreams, certificate integrations, and migration/export tools. Revisit distributed rate-state only when a second traffic node requires it.

For availability, prefer independently running traffic nodes behind an existing load balancer, with centralized desired policy and visible per-node applied revisions. Test node failure and restoration. Keep local data-plane operation possible during controller loss. Do not describe replication of a SQLite file as high availability. Shared counters, certificate renewal ownership, event export and consistent policy rollout need independent designs.

At a later maturity stage, offer controlled canaries, policy promotion between staging and production, optional central administration, and a supported release line. Advanced bot scoring, richer API discovery, custom plugin execution, HTTP/3, and payload inspection for new protocols each require a fresh threat model and maintenance owner.

Avoid adding a second WAF engine, opaque ML blocking, a mandatory external reputation service, arbitrary third-party code plugins, or automatic exception activation just to grow the feature list. Add capabilities when a measured customer need and a testable contract justify them.

## 13. Open-source maintenance and release ownership

Initialize a clean source repository when the owner chooses the publishing location; omit local credentials, archives and cloned reference repositories. Resolve the license choice before public release. Preserve all applicable upstream licenses and notices regardless of the license chosen for original OpenWAF code.

Add CONTRIBUTING, SECURITY, support scope, maintainer roles, issue templates, versioning/migration policy and a coordinated vulnerability-disclosure process. Keep design decisions and known limitations in the repository. Review dependencies for maintenance, license, data exposure and practical removal/migration paths.

Pin runtime, rule and build dependencies. Each update proposal runs compatibility, attack, benign-traffic and policy-migration tests; summarize verdict changes before promotion. Maintain rollback artifacts and offline-install options. Produce checksums, an SBOM and signed release artifacts with provenance. Define which components and operating systems receive security fixes and for how long; do not promise an SLA without staffing it.

Responsibility must include product/operator decisions, engineering review, security validation, deployment testing, documentation and pilot feedback. Before a business-ready claim, budget independent review of the connector, management authorization, rule generation, secret handling and update path. Automated assistance does not replace accountable maintainers.

## 14. Business-ready release checklist

- Documented supported traffic and installation topology, including preventing direct backend bypass.
- Correct and isolated application selection, identity handling, inspection and upstream behavior.
- Narrow exceptions, policy diff/history, safe activation and tested rollback.
- Maintained generic rules and a repeatable upgrade-qualification process.
- Persistent bounded security evidence and an administration audit, with privacy controls and independent export.
- Expiring sessions, usable bootstrap/recovery, authorization, RBAC and revocable automation credentials.
- Reliable certificate lifecycle and externally visible expiry/failure alerts.
- Resource and overload limits verified under adverse traffic; performance envelopes published without exaggeration.
- Recovery demonstrated from backup; control-service loss and traffic-node failure behavior exercised.
- Representative application pilot results and full applicable regression accounting.
- No unresolved release-blocking security findings; other known limitations documented and explicitly accepted.
- Signed, reproducible release artifacts, dependency inventory, support ownership and disclosure process.

## 15. Source and reference policy

Use upstream documentation/source and standards as the first authority. Verify versions and support status when selecting a dependency. Vendor interface screenshots can inform navigation, but are not evidence of detection quality or permission to copy branding or code.

| Reference | What to learn/use |
|---|---|
| [OWASP Coraza](https://coraza.io/docs/) | Engine lifecycle, supported directives, body processing, operators and transformations |
| [OWASP CRS](https://coreruleset.org/docs/) | Generic rules, scoring, paranoia, tuning, plugins and regression expectations |
| [Coraza Caddy connector](https://github.com/corazawaf/coraza-caddy) | Integration behavior, tests and edge compatibility |
| [Caddy](https://caddyserver.com/docs/) | TLS automation, reverse proxy, health checks, reload and operational design |
| [OWASP ModSecurity](https://github.com/owasp-modsecurity/ModSecurity) | SecLang semantics, audit behavior and differential reference cases |
| [NAXSI](https://github.com/nbs-system/naxsi) | Scoped tuning/learning concepts; verify maintained forks before any dependency decision |
| [BunkerWeb](https://github.com/bunkerity/bunkerweb) | Deployment, onboarding and administration ideas; independently review licensing before reusing code |
| [go-ftw](https://github.com/coreruleset/go-ftw) | WAF regression execution and expected-result discipline |
| [OWASP ASVS](https://asvs.owasp.org/) | Security requirements for OpenWAF's own console and API |
| [HTTP RFCs](https://www.rfc-editor.org/rfc/rfc9110) | Protocol semantics and parsing boundaries, including current updates |
| [SQLite](https://www.sqlite.org/whentouse.html) | Embedded storage limits, transactional behavior and recovery |
| [Prometheus](https://prometheus.io/docs/practices/instrumentation/) / [OpenTelemetry](https://opentelemetry.io/docs/specs/semconv/http/) | Metrics design and interoperable telemetry |
| [CrowdSec](https://docs.crowdsec.net/docs/intro/) | Optional behavior/reputation integration and its decision lifecycle |
| [OpenAPI](https://www.openapis.org/) / [ZAP](https://www.zaproxy.org/docs/docker/api-scan/) | API contract tooling and authorized local/staging security tests |
| [Go security tooling](https://go.dev/doc/security/vuln/) | Fuzzing, vulnerability checks and supported runtime updates |

The existing clones are reading material. Importing a directory, claiming a lineage, or copying a UI does not constitute a validated integration. Every adopted capability must have its own accountable implementation, operational behavior and tests.

The prior Windows PL1 shell-command miss is resolved by the upstream engine pin containing the path-normalization fix; the Caddy comparison now requires 403 at PL1 too. No sample-specific rule was added.




