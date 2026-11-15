# Extended browser and shared-source endurance

## Retention-index profile accepted, 15 November 2026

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

The exact package is `29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9`. Capture `476a19d9` independently passes native controls, every latency/headroom gate and exact sender/receiver accounting. The outbox drains empty and the owned lab stops. The preceding retention-index two-core run `ac248019` fails upload latency despite exact event/file accounting.

[Trace, controlled comparison, recovery and complete results](M4-FLUSH-AND-RETENTION.md).

## 15 November: delivery regression passes; shared-source CPU headroom fails

The unchanged exclusive-owner package `66cd7d28...` completes the full
76-minute schedule in `m4-business-abuse-2fab4f73`: baseline 60 seconds,
ERP/storefront/joint abuse 900 seconds each, then shared-source abuse 1,800
seconds. Independent verification reconciles 72,280 requests, 1,216 browser
sessions, 618 new exact files (442,982,400 bytes), and 7,153 identical
sender/receiver records representing 23,587 occurrences. All 1,580 earlier
files (1,132,544,000 bytes) were checked before the run. Original policy and
business state restore, the outbox drains empty and the owned lab stops.

There are zero ingestion timeouts, queue drops, write failures or export
failures. Maximum observed commit is 2,264.155 ms. The previously failing
joint drain completes, and every browser, integrity, responsiveness, coverage
and resource-evidence check passes. This is observed delivery/latency evidence,
not a general storage or deployment guarantee.

| Phase | Seconds | Navigation p95 ms | File p95 ms | Maximum minute CPU % |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 60 | 1202.294 | 3702.070 | 29.260 |
| ERP abuse | 900 | 1167.398 | 4085.926 | 35.250 |
| Storefront abuse | 900 | 1329.009 | 4854.614 | 68.626 |
| Both applications | 900 | 1315.942 | 5557.431 | 72.394 |
| Shared source | 1800 | 1276.919 | 5430.855 | **81.198** |

The full profile is **not qualified**. Its first shared-source minute exceeds
the unchanged 80% CPU headroom limit. The phase average is 53.312%; only the
initial minute fails. Gateway usage in that minute is 271.749% of one CPU,
and both aggregate allocation and component measurements exceed the limit.
There are no missing resource windows or OOM kills. Do not round this into a
pass, drop the initial minute, or replace the fixed limit with the average.

The checker distinguishes evidence validity, browser acceptance, external
qualification and full-profile qualification. Its legacy
`endurance_profile_qualified` field describes external-phase duration; it is
true here while `abuse_profile_qualified` is false. It must not be read as
acceptance of the shared-source profile.

A follow-up tests the existing 200% gateway CPU quota plus `GOMAXPROCS=2`,
reserving CPU for the applications within the same four-CPU/four-GiB slice.
It preserves the package, rules, byte/rate/buffer limits, eight hostile workers,
legitimate uploads and latency/headroom thresholds. This is a new deployment
profile; it cannot inherit the uncapped run's duration qualification.

The first focused attempt `56c22dd3` stops during setup before traffic: its
Go-environment proof runs before a `Type=simple` child has necessarily executed
the gateway. The fixture now uses `Type=exec`, matching packaged service
startup, and verifies native service type before reading the environment.
The short repeat `84e88ef0` passes independent verification across all five
phases, with 60-second baseline/external phases and a 180-second shared-source
phase. It reconciles 6,257 requests, 112 sessions, 66 exact files and 1,758
occurrences in 548 identical sender/receiver records. There are zero ingestion
timeouts, drops, write failures or export failures. Maximum commit time is
372.283 ms. Its maximum minute CPU usage is 57.446%. Shared-source upload p95
is 8,740.938 ms, within the 10,000-ms acceptance limit.

## CPU-reserved extended repeat fails during joint drain

Run `3ba3da30` uses the identical package with the 200% gateway quota and
`GOMAXPROCS=2`. Baseline, 15-minute ERP abuse and 15-minute storefront abuse
pass their browser, responsiveness, integrity and resource budgets. Maximum
minute CPU usage in those phases is 22.44%, 27.01% and 53.41% respectively.

The combined phase completes all 60 browser waves, then fails the existing
drain check with four ingestion acknowledgement timeouts and a 13,197.654-ms
maximum commit. Eleven export attempts fail and recover. The shared-source
phase does not run. The CPU-reserved short result cannot qualify this longer
profile.

Independent closed-capture verification reconciles all 41,235 requests and
11,859 occurrences across 3,496 identical sender/receiver records, including
row sequences, payload bytes, all six sender totals and collector totals.
Both database integrity checks pass and the outbox is empty. Queue drops and
write failures are zero. All 376 completed uploads (269,516,800 bytes) verify.
The original policy and application configuration restore and the owned lab
stops without forced shutdown.

A read-only sample prefix brackets the first timeout counter increase over
63.007 sampled seconds. Aggregate CPU is 43.894%, gateway CPU is 146.095% of
one core, memory full-pressure avg10 remains zero, and I/O full-pressure avg10
peaks at 52.38%. Maximum sampler gap is 1.0002 seconds and collection takes at
most 3.064 ms. Gateway CPU-throttled time increases by 54,696 microseconds in
that interval. I/O pressure overlaps the failure while the sampler continues
running. No transaction-level syscall trace attributes the exact delay.

The CPU reservation improves the short headroom screen, but it does not resolve
extended storage latency. M4-IO-016 stays open alongside M4-CAP-018. The next
step is a bounded investigation of the slow flush path and a measured
persistence correction before repeating the full endurance sequence.

M4, deployment qualification, independent review and the business pilot remain
open. [Candidate contracts](M4-EXCLUSIVE-OWNERSHIP.md).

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

## 13 November: complete instrumented repeat passes

The selected unchanged runtime completes the full 76-minute workload in the
owned four-CPU/four-GiB WSL service slice: baseline 60 seconds, ERP/storefront/
joint abuse 900 seconds each, then shared-source abuse 1,800 seconds.
Independent verification of `m4-business-abuse-3bf23102` accepts every phase and
reconciles 73,156 requests, 1,216 authenticated browser sessions, 618 exact files
(442,982,400 bytes), 7,160 identical sender/receiver security records and 24,520
occurrences. The export outbox is empty. There are zero ingest timeouts, queue
drops or write failures. Four export attempts fail transiently and recover;
this is not a zero-retry result. Original policies and business state restore,
prior-file integrity checks pass, and owned WSL shuts down gracefully.

| Profile | Seconds | Navigation p95 ms | File p95 ms | Maximum minute CPU % |
| --- | ---: | ---: | ---: | ---: |
| Baseline | 60 | 1697.217 | 3188.305 | 23.49 |
| ERP abuse | 900 | 1023.883 | 3466.597 | 28.28 |
| Storefront abuse | 900 | 1149.155 | 3708.389 | 56.06 |
| Joint abuse | 900 | 1137.137 | 3984.437 | 53.10 |
| Shared-source abuse | 1800 | 1116.166 | 4100.485 | 63.26 |

All individual wave and file limits also pass: maximum wave 13,088.634 ms and
maximum file round trip 5,474.491 ms. Report-publication timings include a maximum
per-wave write of 10.810 ms, serialization of 38.993 ms and final write of
41.632 ms. Maximum browser shutdown is 1,265.392 ms. All publication overhead
remains within the existing end-to-end schedule budget. The 4,597 guest samples
have a maximum gap of 1.025 seconds and maximum collection cost of 49.900 ms.

Event commit time still reaches 4,602.022 ms. Auxiliary read-only Windows and
administration observations cover only part of the run; they are diagnostic,
not additional qualification gates. Around the observed commit-maximum increase,
host disk counters reach 55.059 ms per transfer and queue depth nine. This is a
correlation, not proof of a unique cause. Sampling is too coarse to attribute a
particular filesystem operation or establish that the old failure is fixed.

This is one complete retained pass. The earlier `m4-business-abuse-13f08d52`
failure remains failed and its cause remains unresolved. No WAF runtime, rules,
schema, acknowledgement deadline or durability setting changes in this repeat.
M4 remains open. Next: correlate retained guest/process I/O and recovered export
errors with the host-storage spike, then test a bounded controlled I/O-contention
case before claiming the intermittent delay is resolved. Deployment-specific
qualification, real alert delivery, external review and the reviewed pilot
remain separate open gates.


## 13 November: publication and I/O diagnosis

The browser observer now records serialization and write intervals for every
wave report. A separate final-publication record binds the final report bytes
with SHA-256 and records its write interval. Browser shutdown has its own timing.
The parent still measures the complete browser process: report publication,
hashing, shutdown and sidecar publication remain inside the existing schedule
budget. No latency, CPU, upload, acknowledgement or durability limit is relaxed.

The Linux observer adds one-second process I/O counters for the gateway and
collector, and cgroup device I/O counters for the gateway and application
containers. Missing or malformed counters are explicit; the independent checker
requires complete process I/O coverage for captures made with this observer.
Empty cgroup device tables mean no counters exposed, not proof of no disk work.
Process logical bytes must not be confused with physical device bytes.

The independent checker binds timing metadata to the retained report and checks
interval ordering, durations and process counter continuity. Frozen source
markers require this evidence even if a report's version flag is removed.
Historical captures remain verifiable using their original observer format.
134 focused Python checks and five browser harness tests pass. A retained older
capture independently re-verifies without modifying its raw files.

The five-profile, 60-second-per-profile screen `m4-business-abuse-ee0efc7f`
passes all native browser, schedule, latency and CPU gates. Independent checking
reconciles 4,314 requests, 80 sessions, 50 exact files (35,840,000 bytes),
334 exported records and 1,091 occurrences. There are zero ingestion timeouts,
write failures, export failures or pending records. Maximum event commit is
335.676 ms. All 321 resource samples have process and cgroup I/O coverage.
Maximum per-wave serialization is 1.877 ms, per-wave write 2.717 ms and final
report write 0.891 ms. Browser shutdown ranges 161.570?195.742 ms.
Shared-source file p95 is 7,701.556 ms, below the unchanged 10-second budget.
These measurements validate the observer; they do not reproduce the long-run
stall. Gateway logical reads total 305,390,820 bytes while process physical
read bytes remain zero; counters describe different operations and cannot
establish the cause of the earlier I/O pressure. Configuration and business
state restore, prior-file integrity checks pass, and owned WSL shutdown is
graceful. The independent checker explicitly reports
`endurance_profile_qualified: false` for this short screen.
It cannot close the failed extended endurance gate. No runtime, rules, database
schema or durability changes have been made in this instrumentation step.


Idle storage comparisons now retain bounded Windows and owned-WSL evidence.
They do not reproduce or resolve this failure.
[Storage investigation](M4-STORAGE-DIAGNOSTICS.md).

## Retained failure, 13 November 2026

Run `m4-business-abuse-13f08d52` uses the selected M4 package without changes to
runtime or rules. It fails and cannot qualify the longer operating profile.
The planned schedule was baseline 60 seconds, ERP/storefront/joint abuse at
900 seconds each, then shared-source abuse at 1,800 seconds.

| Phase | Observed result |
| --- | --- |
| Baseline | Native browser, integrity, responsiveness, coverage and resource checks pass |
| ERP, 15 minutes | All five native gates and 15 resource windows pass; navigation p95 1.33 s, upload p95 4.35 s |
| Storefront, 15 minutes | All five native gates and 15 resource windows pass; navigation p95 1.27 s, upload p95 4.98 s |
| Both applications | Browser reports successful sessions and 122 exact upload round trips, but work elapsed is 955.19 s against a 905 s allowance; one wave takes 31.63 s against a 20 s limit; drain rejects retained persistence errors |
| Shared source, 30 minutes | Not executed because joint-phase drain fails |

Joint upload p95 is 5.33 s and the maximum is 7.08 s, within the upload budget.
That does not override the wave/coverage failures. All 15 joint CPU windows
remain below 80%, peaking at 65.17% of the four-CPU slice. The largest sampled
allocation memory is about 1.72 GiB of four GiB. Sampling gaps peak at 1.09 s,
with no broad sampler outage. Guest I/O pressure avg10 peaks at 77.34%; CPU and
memory pressure peaks are 14.97% and zero. These are observations, not proof of
which component caused the delay. About 37 seconds of reported browser work
occur after the final wave and include artifact publication overhead.

Captured gateway status retains five ingest acknowledgement timeouts and a
12,311-ms maximum commit latency. Pending writes and export records are zero
by final capture, but health correctly retains the persistence failure history.
Independent SQLite integrity/payload/accounting checks reconcile 41,246 gateway
requests and all 11,912 security occurrences in 3,519 identical local/receiver
records. Export totals agree and the outbox is empty. This establishes no event
loss in the retained capture; it does not qualify acknowledgement latency or
prove arbitrary-fault durability. Full successful-run checks remain unavailable.

Cleanup restores policy/cohort configuration and stops the owned WSL instance.
The failed capture, timing/resource analyses, original source hashes, browser
results, logs and databases remain private. Earlier passing results are retained.

## Corrections after the failed measurement

The local test proxy logged an uncaught client disconnect while sending a denial
for an out-of-scope CONNECT request. Denial handling now tolerates socket errors,
closes the connection and retains blocked-target/saturation accounting. Six
regressions cover cancellation and a real allowed loopback request plus external
rejection. Baseline code reproduces the cancellation failures. No external
connection is attempted by those controls.

The harness previously waited 90 seconds for healthy storage even after a
nonzero permanent persistence counter, then misleadingly reported an undrained
queue. It now fails immediately with a persistence-specific diagnostic while
retaining all counters. Recoverable export retries remain eligible to drain;
separate regressions distinguish them from ingest failures. Neither correction
changes WAF durability or relaxes a qualification threshold.

## Bounded extended schedule

`qualify-browser-nat.py --extended-endurance` explicitly opts into longer
bounded phases. Default screens retain the five-minute ceiling. Extended
external phases are limited to 30 minutes each and shared-source phases to
60 minutes, in whole minutes. The report pins the schedule. The independent
checker reconstructs phase durations and requires matching browser deadlines;
removing a schedule cannot promote a longer phase through legacy validation.

The browser subprocess deadline is the greater of 15 minutes and the phase
length plus two minutes. This permits the longer workload to finish; it does
not relax the existing five-second coverage tolerance, latency budgets, exact
upload round trips or rejection/error checks. Resource budgets still apply to
every minute-long window and the whole phase. Event delivery and all prior/new
file contents still require independent reconciliation from captured bytes.

Preparation found that the old 4,000-second sampler and one-hour WSL keepalive
would end before this schedule. Both now have four-hour ceilings. Normal
cleanup stops them earlier. These are qualification-tool limits; gateway and
application resource allocations are unchanged. The lab retains a four-CPU,
four-GiB service slice and is not an independent continuously available host.

All 125 focused tooling tests pass. The previous five-minute-per-phase capture
also passes the updated checker in memory without rewriting historical proof.
No extended pass, platform-stability qualification or business-pilot entry is
claimed. The failed run retains its original frozen measurement sources.

Reproduction on the explicitly owned isolated WSL fixture:

```sh
python scripts/qualify-browser-nat.py --package QUALIFIED_PACKAGE --wsl-fixture OWNED_FIXTURE --abuse-seconds 900 --shared-abuse-seconds 1800 --extended-endurance --nat-client-buffer-mib 24 --nat-body-rate-kib 192 --nat-body-burst-kib 5120 --reserve-upload-body --prior-files PRIOR_FILE_MANIFEST
python scripts/check-browser-nat-evidence.py PRIVATE_RESULT --package QUALIFIED_PACKAGE
```

Next: isolate acknowledgement/fsync and Windows artifact-write latency in a
bounded owned-lab storage screen, then correlate a controlled joint workload
with storage/pressure evidence. Correct the measured cause and require a passing
short screen before repeating all extended phases. Preserve existing durability,
latency, coverage and headroom requirements. Selected-deployment qualification,
real recipients, off-host supervision, independent review and the 30-day pilot
remain required. Personal manual testing stays deferred.
