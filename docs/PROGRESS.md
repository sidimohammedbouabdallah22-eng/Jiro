# Progress toward an SMB deployment

19 November 2026, fresh-OS recovery of the business baseline and phone state.
A new Ubuntu guest passes 19 recovery checks, both browser phases and a restored
OS reboot. The identity relay now refreshes its Docker endpoint during startup,
with the repair applied to the active reference. Streamed inputs, discard and
hash-verified archive compression keep the measured host reserve above 15 GiB.
The maintainer's phone sign-in on this guest is pending. Next verify that sign-in
and retire the disposable VM. Both guests use this physical PC. M4 is open.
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
[Evidence](M4-FLUSH-AND-RETENTION.md).

15 November 2026, flush follow-up. A covering index removes repeated payload
page scans during retention accounting. Windows/Linux tests, vet, full CRS,
combined recovery and short I/O checks pass on package `29a27ddc...`. Its full
two-core run reconciles every event and all 618 uploads with zero ingestion
timeouts, drops or write failures. Upload latency still exceeds the existing
10-second budget. Next screen a 2.5-core gateway quota inside the same aggregate
allocation, then repeat extended qualification if that screen passes.
[Measured results](M4-FLUSH-AND-RETENTION.md).

15 November 2026, extended follow-up: the 76-minute exclusive-owner run completes
with zero ingestion timeouts, drops, write failures or export failures.
Independent verification reconciles 72,280 requests, 618 new files and 23,587
occurrences. Browser/workflow and delivery checks pass, including the previously
failing joint phase. Full acceptance remains blocked by one shared-source CPU
minute at 81.198%, above the fixed 80% limit. The CPU-reserved short profile
passes, but its extended repeat fails joint drain with four ACK timeouts and
a 13.198-second commit. Independent checking reconciles all 11,859 occurrences
and 376 completed uploads. I/O pressure overlaps the failure while CPU stays
below budget. Next investigate the slow flush path before another persistence
correction and endurance repeat. M4 and business-pilot gates remain open.
[Complete result and limits](M4-EXTENDED-ENDURANCE.md).

15 November 2026: the exclusive-owner prototype passes Windows regression and
complete package recovery after correcting cancelled-rollback cleanup,
readiness-time SIGTERM handling in both services, and a cold journal surviving
no-op reopen. Strict backup/capture guards remain. Three interrupted writes,
replacement backup/restore, rollback and five authentication proofs pass on
the exact package. Native Linux regression/vet and all 5,193 CRS cases also pass.
The four-phase short I/O screen independently reconciles 3,695 requests, 40 files
and 1,108 occurrences, with zero ingest timeouts/drops/write/export failures and
331.704-ms peak commit. Extended endurance and deployment/pilot gates remain
open. Next: repeat extended joint/shared-source endurance on this exact package.
[Evidence and compatibility contracts](M4-EXCLUSIVE-OWNERSHIP.md).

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


12 November 2026, current-package clean-OS business recovery passes native and
independent verification. Dolibarr/PrestaShop schemas, rows and both application
volumes match the cold checkpoint with the source stopped. All 182 existing
files, four new exact uploads, four browser sessions and 165 requests pass.
All four security records reconcile; thirteen invalid claims reject. SQL replay
now batches transactions with an explicit final commit, preserving checkpoint
bytes and server durability. Seventy-nine focused checks pass. The interrupted
attempt stays failed and retained. The clean guest finishes powered off. M4
remains open for actual deployment qualification, independent review and the
reviewed pilot; personal manual testing is deferred.
[Recovery evidence and boundaries](M4-BUSINESS-RECOVERY.md).

12 November 2026, exact-build interruption/replacement/upgrade/rollback
repetition passes on a retained Ubuntu VM. Three power cuts preserve acknowledged
state, replacement verifies twelve events and 122 audit records, and MFA/scoped
credentials survive. A manual operator lab uses separate Windows Jiro state and
retained real application recovery copies. Browser sign-ins, real CRS blocks and
policy/event persistence are verified before handoff. The maintainer subsequently deferred personal manual testing until readiness.
That workspace is stopped; current work follows the clean-OS business recovery
and remaining deployment/review/pilot gates. [Manual checklist](MANUAL-TESTING.md), [recovery](M4-RECOVERY-REHEARSAL.md).

12 November 2026, the new candidate's full 21-minute shared-NAT business
endurance repeat passes after an owned-lab time synchronization correction.
Independent verification reconciles 19,346 requests, 178 exact uploads and
5,868 event occurrences with zero loss/write/ingest failures. All 21 native
minute windows verify. Peak minute CPU is 79.44% against the 80% cap, so the
qualification margin is narrow. New clock and phase-boundary regressions join
71 passing focused Python checks. [Evidence and limits](M4-IDENTITY-OPERATIONS.md).

12 November 2026, the management TLS monitoring gap is fixed. Named local
private-CA TLS, real confidential-client Keycloak recovery, enforced local TOTP
during provider outage and independent watchdog supervision pass byte-level
verification on the new candidate. A security event pending at backup reaches
the receiver after restoration, with all four final events reconciled. Six
secondary watchdog transitions acknowledge. These remain local qualification.
New-candidate fresh-host recovery, actual deployment choices and human
notification, independent review and the 30-day pilot remain open.
[Evidence and exact candidate](M4-IDENTITY-OPERATIONS.md).

9 November 2026, Dolibarr, PrestaShop and Jiro pass coordinated recovery on a
new stock Ubuntu 24.04 VM with the source WSL2 distro stopped. Both database
schemas/row sets and application volumes match the checkpoint. All 182 existing
files survive, followed by four new exact upload/download round trips. Four
browser sessions and 164 requests pass. All four security records reconcile
with zero storage/delivery failures. Ten invalid qualification claims reject.
The independent byte-level checker passes. The VM and source distro end stopped.
This closes the controlled fresh-OS business recovery gate. Actual deployment
configuration, notifications/supervision, independent review and the pilot remain
open. [Evidence, reproduction and scope](M4-BUSINESS-RECOVERY.md).

9 November 2026, the selected package passes three power cuts, replacement
restore, upgrade/rollback and fresh-OS recovery on a newly provisioned Ubuntu
24.04 VM. Verified application TLS, administrator passkey/TOTP, scoped tokens
and application isolation survive recovery. All eighteen final security records
and 151 administration records reconcile. Fifteen alert cases pass, including
the shipped systemd timers and missing-sample delivery while sampling is stopped.
Fourteen alert transitions acknowledge. The fixture ownership guard now supports
both owned layouts with exact service identities and six regression checks.
The runtime package remains unchanged. M4 remains open for fresh-host business
dependencies, actual deployment TLS/provider recovery and notifications,
watchdog supervision, independent review and the reviewed business pilot.
[Fresh-host qualification](M4-FRESH-HOST-RECOVERY.md), [alerts](PILOT-ALERTS.md).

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

8 November 2026, upload-route reservation follow-up. The selected Jiro package
passes the full twenty-one-minute WSL2 sequence, including all four five-minute
abuse phases and shared-source uploads. Independent checks verify 19,503 requests,
336 browser sessions, 178 exact files and 6,029 security occurrences in 1,805
identical sender/receiver records. All attempted uploads commit. Ingest timeouts,
queue loss, write failures and export failures are zero, with an empty outbox.
Maximum native gap is 1.020 seconds and maximum one-minute allocation CPU
is 64.30%, below the unchanged 80% gate. The profile uses 192 KiB/s and
5 MiB aggregate burst per application/client. ERP reserves 160 KiB/s and 4 MiB
for its exact upload route, leaving 32 KiB/s and 1 MiB for other bodies. These
are workload-qualified operator choices. Same-route abuse still competes for
reserved credit. Existing policies retain their behavior by default. M4 remains
open for deployment-specific qualification, independent review and the business
pilot. [Measurements and limits](M4-NAT-ABUSE.md).

8 November 2026, full local WSL2 endurance completes. Baseline and all three
five-minute external-abuse profiles pass every workload/resource gate. The
five-minute shared-source profile completes but refuses legitimate uploads.
Independent checks reconcile 19,087 requests, 136 exact files and 5,625 security
occurrences in 1,792 identical receiver records. Ingest timeouts, queue loss,
failed writes and export failures are zero. Maximum sampling gap is 1.019 seconds
and maximum one-minute CPU is 70.18%. Thirty-two false proofs are rejected.
The dedicated distribution and original VM are stopped. M4 remains open for
shared-source contention and the remaining deployment/review/pilot gates.
[Full results and scope](M4-NAT-ABUSE.md).

8 November 2026, local qualification backend. Idle-host VirtualBox testing still
reproduces long sampling/acknowledgement delays. Browser failure diagnostics and
partial-upload evidence retention are fixed with regressions. A dedicated WSL2
lab reuses the checksum-verified owned business fixtures and the same server
binary in an enforced four-CPU/four-GiB service slice. Its short baseline and
all external-abuse phases pass. All 4,265 requests, forty files and 1,043 security
occurrences reconcile with zero ingest timeouts and a 1.005-second maximum
sampling gap. Thirty-two false proofs are rejected. The shared-source upload
boundary remains failed. M4 remains open. [Profile and evidence](M4-NAT-ABUSE.md).

8 November 2026, export recovery and longer M4 testing. A reproduced empty-outbox
read-timeout health bug is fixed with a failing-before-fix regression. Two clean
two-MiB-burst baselines fail, including a legitimate upload refusal, rejecting
that workload profile. The new candidate passes a three-MiB baseline, then its
five-minute ERP phase fails latency, native sampling and one ingest
acknowledgement. All 4,502 requests, fifty-two exact files and 659 occurrences in
250 identical sender/receiver records reconcile. Remaining abuse phases have
not started. Every owned VM cleanup succeeds and restores one vCPU. M4 remains
open. [Results and binary identities](M4-NAT-ABUSE.md).

7 November 2026, resumed M4 qualification. The three-MiB body-burst endurance
run reconciles 14,683 requests, 136 committed files and 3,760 occurrences in
1,188 identical sender/receiver records, but fails coverage, native sampling
and same-source browser gates. The browser schedule now uses a fixed monotonic
epoch, records start delays and checks its timing evidence independently.
Abuse testing requires a passing no-abuse baseline. Invalidated measurements
are rejected explicitly. A subsequent diagnostic run observes heavy host CPU
contention and two ingest acknowledgement timeouts. Its twenty committed files
verify and cleanup restores the VM to powered off with one vCPU. The diagnostic
source-edit invalidation and all failures are retained. A repeat on an eligible
host and final-package qualification remain open.
[Results and measurement changes](M4-NAT-ABUSE.md).

8 November 2026. The clean fixed-schedule screen passes baseline and individual
ERP/storefront abuse gates. Combined pressure still fails file latency and
coverage, and shared-source pressure refuses legitimate uploads. All 3,983
requests, forty committed files and 756 occurrences in 282 identical receiver
records reconcile. Twenty-nine false evidence cases are rejected. A two-MiB
burst experiment stops at its failed baseline before hostile work. Ten files
verify, and stalled VM shutdown is recovered. Cleanup now records and rejects
forced shutdowns for qualification. The VM is off with one vCPU. Extended
endurance, final-package checks, independent review and pilot gates remain open.

Update on 6 November 2026: the unchanged candidate passes a thirty-minute joint ERP/storefront phase, all 2,250 endurance requests and all six five-minute resource/latency windows. The full suite reconciles 2,888 requests and 42 security occurrences. CPU-abuse qualification retains a failed wide-Unicode run with eight timeouts; a separate one-slot/body/rate mitigation run reconciles 1,364 requests and 911 security occurrences. One slot still saturates CPU, while the stricter 64-KiB/one-request-per-second profile restricts legitimate uploads. Longer hostile load, reverse/simultaneous attacks and actual deployment qualification remain open. [Exact evidence and tradeoffs](M4-JOINT-ENDURANCE-ABUSE.md).

The 5 November boundary/replay candidate `1af405f4227a` adds exact-limit JSON/multipart coverage and a joint ERP/storefront profile. All 1,013 requests and 47 security occurrences reconcile. The same package repeats all 19 ERP and eight storefront functional cases. Bursts reach 32 clients; a five-minute profile with one 700-KiB ERP file every four seconds plus one storefront read/second passes. The heavier upload screen saturates the one-vCPU guest and is rejected as an operating profile. This is preliminary lab evidence, not customer sizing. [Joint workload and limits](M4-JOINT-BUSINESS.md), [exact-build ledger](M4-CURRENT-CANDIDATE.md). Longer endurance, broader authenticated writes and final-package operational requalification remain open.

Assessment date is 5 November 2026. M2 and M3 are complete for their scoped Linux amd64 reference profiles. M4 is in progress with isolated real-product qualification, separate clean-OS WAF recovery and pilot preparation. Qualification is tracked separately from feature implementation.

| Area | Implemented foundation | Remaining gate |
|---|---|---|
| M0 security contract | Real Coraza/CRS, recorded connector decision, regression corpus and protocol checks | Wider adverse framing/protocol coverage and independent review |
| M1 dependable policy | Typed application policies, scoped exceptions, complete-deployment validation/atomic activation, history and rollback | Representative application tuning and additional adverse update qualification |
| M2 operable appliance, Linux amd64 | Bounded durable events, shared ingestion/checkpoint writer, acknowledged event/audit export, recovery tooling, monitoring, systemd package, certificate renewal consumption, transactional schema startup, administration journal, Ubuntu 22.04/24.04 amd64 fresh-VM workflows and two-hour Windows/WSL fault profiles | Closed for Ubuntu 24.04 reference sizing and guest interruption plus the concrete r5/r6 upgrade/rollback pair. Ubuntu 22.04 covers functional compatibility. ARM64 and physical host/controller power failure remain separate |
| M3 business controls | Trusted-proxy identity, isolated hostname-routed applications, bounded application/client rates, fixed admission shares, local administrator/operator/viewer accounts, versioned session revocation, scoped expiring automation tokens, authenticator MFA with deployment enforcement and enrollment-only recovery, application assignments for accounts/tokens, bootstrap-only factor recovery, named policy audit, passkeys, OIDC, bounded upstream pools and a pinned rule-update pipeline | Closed for the Linux amd64 reference profile. Native two-hour endurance, three guest poweroffs and r2/r6 upgrade/rollback passed |
| M4 qualified pilot | Full CRS accounting, pinned application/identity lifecycle checks, native colocated capacity/fault/delivery measurements, large-body profiling with a conservative downstream regex optimization, CPU-heavy application competition, reviewed tuning and a bounded pilot evidence collector | Independent patch review, actual business workload/body/admission/headroom qualification and endurance, pilot identity/TLS/factor recovery configuration, 30 reviewed pilot days, deployed drills and independent review |
| M5 release | Pinned dependencies, notices and local packages/checksums | Final license decision, publishing/support ownership, signed release artifacts, SBOM/provenance and supported upgrade line |

The project has a multi-application operating foundation with fixed admission shares and deployment-wide roles. SMB production readiness still depends on access-control review, representative abuse/sizing tests and sustained application qualification. Passing the upstream corpus establishes connector compatibility within its documented test profile and platform expectations. Pilot evidence must establish business-workflow compatibility and operating reliability.

M2 closure covers native Ubuntu 24.04 gateway-only sizing at 25 requests/second for two hours, three abrupt guest poweroffs and the concrete r5/r6 live upgrade/rollback pair. M3 now includes scoped revocable automation credentials, configurable administrator MFA enforcement and application assignments with filtered reads and merged policy writes. Passkeys, OIDC, upstream pools and pinned rule-update qualification are implemented. The final M3 native run passed 179,791 requests over two hours at 24.97 requests/second, with zero unexpected responses/network errors, 187.61-ms p95 and 94.84-MiB gateway peak RSS. Three abrupt guest poweroffs, persisted authentication/authorization and actual r2/r6 upgrade/rollback passed. [M3 gates and evidence](M3-COMPLETION.md) ARM64 is tracked separately as an experimental platform target. The shared-writer correction already passes two-hour Windows and WSL fault profiles with zero acknowledgement/client errors and complete reconciliation. Earlier failed runs remain recorded. [M3 assignment and enforcement contract](M3-AUTHORIZATION.md), [M3 credential contract](M3-AUTHENTICATION.md), [M2 gates and evidence](M2-QUALIFICATION.md), [ARM64 criteria](ARM64-QUALIFICATION.md)

The expanded M4 real-product run passed 22 cases: DVWA attack baselines and WAF blocks, ordinary WordPress workflows, narrow DELETE tuning, actual Keycloak MFA, local authorization/revocation and scoped monitoring, plus signing-key rotation, real-time session expiry, local/provider account disable and provider outage/recovery. Provider account disable blocks fresh login; existing local sessions require local revocation or expiry. This is a controlled workflow set, not an aggregate false-positive rate or customer capacity claim. [Application qualification](M4-QUALIFICATION.md)

Native capacity qualification records a successful five-request/second colocated one-vCPU reference profile: five/ten-minute mixed schedules, separately bounded large JSON, concurrent admission fairness, slow/unavailable backends and receiver outage/recovery. All 5,342 gateway requests and 1,246 security records / 1,289 occurrences reconciled, including captured database payloads. Ten and 25 requests/second produced admission refusals under those settings. Subsequent CPU profiling identifies regex scans and a conservative downstream ASCII guard: the native targeted 900-KiB sample falls from 5.23 s to 0.82 s. CPU-heavy cross-application measurements include Unicode fallback and an explicitly tested one-slot admission policy. Unicode remains expensive and shares do not establish CPU-time isolation. Customer workload/headroom and abuse endurance remain open. [CPU evidence and patch responsibilities](M4-CPU-QUALIFICATION.md), [capacity results](M4-CAPACITY-RESULTS.md), [findings](M4-FINDINGS.md)

The roadmap's pilot gate remains 30 consecutive days of reviewed operation, plus successful recovery and upgrade/rollback exercises. The collector and systemd templates are prepared; no business pilot or 30-day clock has started. A continuously available host, application owner and operational reviewer remain to be chosen. Independent review and release ownership remain requirements for a business-ready claim. [Pilot procedure](PILOT.md) · [Roadmap](../ROADMAP.md) · [Trusted proxy contract](TRUSTED-PROXIES.md)

The corrected CPU-qualification candidate passes the full 5,193-case corpus on
Windows and Linux and repeats all 22 real-product cases. Pre-expired/in-flight
total request deadlines no longer degrade backend circuits; genuine backend
timeouts still count. Repeated native competition verifies successful payload
digests, zero evidence loss and zero false backend failures on the corrected
build. The optimized-engine five/ten-minute reference also passes; its report
retains its earlier binary identity. Unicode-heavy saturation and customer
headroom remain limitations, not closed pilot gates. [Evidence and scope](M4-CPU-QUALIFICATION.md)

The same corrected binary now passes a 30-minute mixed application phase at five
requests/second (190-ms p95), with all 11,342 frontend requests independently
accounted across the full run. Verified-TLS fresh/persistent HTTP/1.1 and HTTP/2
workloads, concurrent streams, session resumption, body integrity and certificate/
authority rejection checks also pass; all 1,846 transport requests reconcile.
Both sustained operating budgets and complete native/management observation are
enforced. The test-CA issuer correction is retained as a failed fixture, with no
verification bypass or production change. [Corrected-build endurance and transport evidence](M4-ENDURANCE-TRANSPORTS.md)

The exact corrected candidate now also passes actual previous-M3 upgrade and
rollback, three abrupt guest interruptions and a separate replacement-directory
restore with copied TLS/credential/authentication assets and real post-restore
passkey/MFA checks. Event/audit receipts and archived measurement sources verify.
The VM is stopped and failed evidence retained. That same-VM run does not supply
fresh-host evidence; the later separate clean-OS drill below does. Deployed
alerts and the actual pilot remain open. [Recovery rehearsal](M4-RECOVERY-REHEARSAL.md)
The first representative business sets now pass: 14 Dolibarr cases and six
PrestaShop cases, including committed document/order state and exact delivery
accounting from captured databases. The Dolibarr set includes reader assignment,
permission boundaries and paired missing/invalid/valid CSRF-token checks.
Storefront qualification exposed a schema-2
Host rewrite; the corrected candidate preserves validated application authority
and passes full Windows/Linux tests and both 5,193-case CRS runs. Prior endurance
and recovery evidence remain identified separately; the new candidate now also
passes exact upgrade/rollback, three interruptions, replacement-directory recovery
and a 30-minute mixed reference (480-ms p95, complete event accounting). Extended business
workflows, actual business capacity, customer deployment/factor recovery, business-database recovery, alerts and the actual
pilot remain open. ERPNext follows this first cohort. [Workflow matrix](M4-BUSINESS-APPLICATIONS.md),
[5 November results and candidate identity](M4-BUSINESS-RESULTS.md) ·
[Current-build qualification ledger](M4-CURRENT-CANDIDATE.md)

The current build's verified-TLS H1/H2/resumption repeat now passes with 1,846
requests and 458 records/459 occurrences independently reconciled. A fresh
22-case DVWA/WordPress/Keycloak run also passes, including real MFA, signing-key
rotation, expiry, disable and outage/recovery. Sources and exact executable
identity verify; provider settings are restored and the VM is off. These close
the lab repeat gates, not customer configuration or the 30-day pilot.

Separate clean-OS restoration now passes on Ubuntu 24.04 amd64. The target has
no prior OpenWAF identity/state and is provisioned from the pinned stock image;
the donor is off before activation. All 16 checkpoint security events, two new
attack events, 165 existing independent audit-receiver records and all 151
restored-journal records (including shutdown) verify from captured bytes.
Policies/history, six deployment assets, passwords, enrolled passkey/TOTP and
scoped authorization survive. The checker rejects 12 invalid proofs; both VMs
end off and failed attempts remain retained. This qualifies WAF/reference
receiver recovery with controlled backends, not business-database DR. Deployed
fault/alert drills subsequently pass as described below. [Fresh-host findings and procedure](M4-FRESH-HOST-RECOVERY.md)

The deployed fault/alert lab passes 14 cases and independently reconciles 12
acknowledged alert/recovery transitions, including an uncertain-ack replay stored
once. The bounded watchdog runs separately from sampling, persists pending
delivery and alerts on failed, unreadable or missing evidence. Real certificate,
export and isolated disk-full failures are exercised. One deliberately failed
event write is accounted separately; all three committed security records and
33 final audit records reach their receivers. Windows/Linux watchdog tests and
existing Windows pilot tests pass. Actual recipient notification, automatic
scheduling and external supervision remain deployment gates. M4 and the business
pilot remain open. [Alert setup and qualification](PILOT-ALERTS.md)

The expanded business cohort now passes 19 Dolibarr and eight PrestaShop cases.
Native CSV import and multipart attachments, contacts/validated sales orders,
reader boundaries, incorrect-password rejection and cart removal/re-addition
are covered without new rule exclusions. A separate read-only DB/file probe
confirms ERP rows, totals, imported-customer uniqueness and exact document bytes.

Both products separately complete ten minutes at five requests/second, after
direct and protected screens. All 6,960 protected load requests and known 403/413
occurrences reconcile from captured databases. Endurance p95 is 111.617 ms for
Dolibarr and 251.230 ms for PrestaShop. The higher observed phase-average CPU
readings are 13.40% and 53.01%; virtualized counter disagreement is documented
and checked conservatively. Native monotonic alignment, seven adverse accounting
tests and four paging tests guard against false capacity claims. A real
post-load storefront repetition reads both event pages and verifies all 551
retained records. The VM is off, with all failed fixtures retained.

These are separate small-fixture profiles, not joint ERP/storefront or customer
sizing. Next capacity gates are larger/native formats, stronger concurrency,
authenticated commerce writes, longer endurance and combined application
contention, followed by the selected pilot workload/host. Native export,
broader roles/back-office workflows and the remaining operational/review/pilot
gates stay open. [Business results](M4-BUSINESS-RESULTS.md),
[capacity evidence and caveats](M4-BUSINESS-CAPACITY.md)


7 November 2026. Candidate `7be7bc728f08` adds bounded admission waiting,
per-client buffer budgets and accurate refusal summaries. It includes earlier
idle-connection eviction and recovery of export health after a verified late
checkpoint. Both full platform suites pass, including 5,193 CRS cases each,
focused Linux race checks and 27 real-business functional workflows.

The four-vCPU/4-GiB abuse profile passes ten minutes per direction and ten minutes
simultaneously. All 93 file workflows and six five-minute windows pass. Captured
accounting reconciles 9,198 requests and 6,640 occurrences in 2,346 records.
Thirteen false evidence claims are rejected. The two-peer held-request boundary
records two legitimate 503s and complete reclamation. Its 804 requests, seven
files and two occurrences verify, as do the prior failed run's 33 files.
Ten false boundary claims are rejected.

One boundary boot stalls before setup and requires a cold restart. That failure,
all failed profiles and the passing evidence are retained. The VM is off and its
original one-vCPU allocation is restored. Full browser/shared-NAT workload,
final-package deployment repetition, independent review and pilot gates keep M4
open. [Results and limits](M4-SUSTAINED-FAIRNESS.md),
[current-build ledger](M4-CURRENT-CANDIDATE.md).

7 November 2026, browser/NAT follow-up. Candidate `20031ed996b3` clears a
completed request-body deadline before upstream processing. A real-socket
regression reproduces an empty GET 200 on the prior package and passes with the
fix. Both platform full suites pass, including 5,193 CRS cases each, plus
focused Linux race checks. Native fixture domain rewrites, storefront module
caches and the browser measurement proxy are corrected as failures expose them.

The full-browser reference and four-wave shared-NAT screen pass. Verification
reconciles 1,201 requests, seventeen committed files, three absent refused
uploads and 339 occurrences in seventeen identical receiver records. Twelve
false evidence claims are rejected. Strict controls from the prior API-abuse
profile reject normal browser assets even with separate user addresses. The
passing NAT screen uses explicitly higher experimental limits on four vCPUs.
Their abuse/endurance qualification remains open. All failed runs are retained,
including an unresolved guest boot stall and a sampling-gap timeout run. The
VM is off and restored to one vCPU. [Browser results and next gates](M4-BROWSER-NAT.md).
