# Extended browser and shared-source endurance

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
