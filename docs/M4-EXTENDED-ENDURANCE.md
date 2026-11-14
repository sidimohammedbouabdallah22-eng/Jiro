# Extended browser and shared-source endurance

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
