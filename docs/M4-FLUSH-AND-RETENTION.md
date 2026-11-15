# Durable flush and retention accounting investigation

The CPU-reserved extended run `3ba3da30` failed joint drain with four ingestion
acknowledgement timeouts and a 13,197.654-ms maximum commit. Its databases and
all 376 completed files reconcile. The failure bracket overlaps high I/O
pressure, with a continuous sampler and CPU below the allocation budget.
[Retained endurance evidence](M4-EXTENDED-ENDURANCE.md).

The API's historical `max_commit_ms` counter times the store's write/retry
operation. It includes SQL preparation, retries and the durable commit.
It does not measure fsync alone. Syscall traces are needed to distinguish
those parts of a slow transaction.

## Current gateway sync trace

The unchanged `66cd7d28...` package completes the bounded four-phase I/O trace
in `ce97cf82`. The frozen parser accepts 1,747 complete sync calls and no
incomplete, failed or unparsed calls. Database roles comprise 429 repeating
sequences of journal, journal, database and journal syncs. There are 1,287
journal syncs, 429 database syncs and 31 other-file syncs.

The slowest journal sync takes 325.640 ms. The largest observed four-call
sequence spans 644.954 ms, including 315.601 ms inside sync syscalls. The
cumulative commit maximum is 716.734 ms and ingestion timeouts stay at zero.
Tracing adds overhead. This short capture does not reproduce the 13-second
endurance tail. Exclusive ownership still performs four sync calls per
observed steady-state sequence, despite changing their file roles.

## Retention accounting read amplification

Every event transaction enforces the logical retention budget with
`SELECT count(*),coalesce(sum(size),0) FROM events`. The pinned SQLite planner
reports `SCAN events`, which traverses payload-bearing table pages. An isolated
variant adds `events_size ON events(size)`. The planner then chooses
`SCAN events USING COVERING INDEX events_size`.

The controlled comparison uses the unchanged store, collector and connector
from `66cd7d28...`, with only that index added in the middle variant. It runs
table scan, covering index, then table scan again. Each run has 3,500- and
10,000-record seeds, 160 acknowledged records per profile, simultaneous pairs,
and bounded fsync pressure. Captures retain the actual helper/source hashes.

| Variant at 10,000 rows | Process logical read characters | Read calls | ACK p95 ms | ACK maximum ms |
| --- | ---: | ---: | ---: | ---: |
| Table scan | 1,499,167,049 | 366,741 | 24.872 | 123.805 |
| Covering index | 341,605 | 349 | 1478.548 | 2133.641 |
| Table scan repeat | 437,271,670 | 107,070 | 1375.611 | 1620.502 |

The index cuts sampled logical reads by approximately 4,389 times against the
first comparison. Physical read bytes are zero in each of these samples.
The middle and final runs both experience much larger latency, so the
comparison establishes read-amplification reduction while leaving the cause
of the long sync tail unresolved. It does not establish an ACK-latency gain.

Independent SQLite verification covers all six profiles and 41,460 receiver
records in total. Every deterministic payload, receipt digest, retained row,
sequence, durable total and empty outbox checks correctly. Intentional
10,000-row retention is accounted for. There are no append errors, ingestion
timeouts or export failures in these bounded comparisons.

## Candidate correction and qualification

The correction creates the covering index inside the existing startup schema
transaction. Schema version remains 2. The database page cap also covers the
index. A database without room for index creation can fail startup at that
stage, retaining the existing page budget and transactional rollback behavior.

A regression first reproduces the payload scan, then verifies the covering
plan after reopening a schema-2 database without the index. The retained event,
schema version and durable accounting survive. Existing startup-cancellation,
retention, disk-budget and recovery tests remain applicable.

Candidate `rule-candidate-m4-retention-index-20261115` has package SHA-256
`29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9`
and gateway SHA-256
`20641e4d1f917aed34d0bd69eadbf07c1c82c6c883c0821284855c5b0c0320fb`.
Full Windows tests, vet and all 5,193 CRS cases pass. Combined package recovery
`e55957f6` passes against the preceding `66cd7d28...` package, including three
interrupted writes, replacement backup/restore, rollback and five
authentication proofs. Independent verification binds both packages and the
frozen recovery harness. The VM is stopped afterward.

The initial rehearsal `9144706f` fails before installation because the VM has
insufficient disk space. Retired binary copies from four earlier owned
fixtures are inventoried and removed, reclaiming 1,176,154,521 bytes. Their
configuration and databases remain in the VM, and host packages/reports remain
available. The retry succeeds. The fixture also stops the packaged default
service before installing when no owned override exists.

Native Linux tests, vet, packaged shutdown checks and all 5,193 CRS cases also
pass. The untraced four-phase I/O screen `4f8afc63` reconciles 3,624 requests,
40 exact uploads and 1,037 occurrences in 329 identical records. It has zero
ingestion timeouts, queue drops, write failures or export failures, with a
373.525-ms maximum write/retry operation. An earlier attempt `846d9224` stops
at clock preflight before traffic, and its failed observations remain retained.

## Two-core extended result and responsiveness follow-up

The complete 76-minute run `ac248019` reconciles 68,797 requests, 618 exact
uploads and 20,136 occurrences in 7,006 identical sender/receiver records.
It has zero ingestion timeouts, queue drops or write failures. Two export
attempts fail and recover, the outbox drains empty, and the maximum write/retry
operation is 2,928.576 ms. All CPU-headroom windows pass, with a maximum of
62.526% of the four-CPU allocation.

The full profile fails responsiveness. Three combined-phase uploads take
10,031.127 to 10,353.328 ms, above the existing individual 10,000-ms limit.
Shared-source file p95 reaches 10,444.305 ms. Every uploaded file verifies.
The two-core gateway quota and `GOMAXPROCS=2` therefore have insufficient
responsiveness margin in this longer workload.

The supplemental Windows observer retains 780 available counter samples.
SSH startup latency prevents the supplemental clock observations from meeting
the preflight helper's strict 500-ms round-trip bound for complete windows.
Their 149 in-workload dual-clock observations show a maximum monotonic versus
raw-clock interval difference of 0.000024 seconds. These observations supplement
the separate passing startup clock preflight.

The 250% gateway CPU quota with `GOMAXPROCS=3` passes the short follow-up
`3de76e4d` inside the four-CPU/four-GiB allocation. Independent verification
reconciles 6,339 requests, 66 exact files and 1,838 occurrences in 563 identical
records. All five phases satisfy responsiveness and resource budgets. Maximum
minute CPU usage is 65.513%, shared-source upload p95 is 7,605.386 ms and maximum
write/retry time is 385.479 ms. Ingestion timeouts, drops and write failures are
zero. The complete 76-minute repeat of that profile also passes, as detailed below.

The acceptance checks retain the 80% aggregate CPU limit and the existing
upload/navigation deadlines, hostile workers, body-byte rates, buffer bounds
and rules.

## Completed 2.5-core extended qualification

Capture `476a19d9` passes the complete 60/900/900/900/1800-second sequence.
Independent verification reconciles 72,795 requests, 1,216 sessions, 618 exact
files totaling 442,982,400 bytes, and 24,090 occurrences in 7,162 identical
sender/receiver records. All earlier retained files also verify. Ingestion
timeouts, queue drops, write failures and export failures are zero. The outbox
drains empty. Peak write/retry time is 1,810.265 ms.

| Phase | Maximum minute CPU, percent of four CPUs | Navigation p95 ms | Upload wave p95 ms | File p95 ms |
|---|---|---|---|---|
| Baseline | 23.824 | 2059.517 | 7422.626 | 3203.760 |
| ERP abuse | 28.482 | 1124.117 | 8923.268 | 3866.690 |
| Storefront abuse | 55.728 | 1174.736 | 8641.097 | 4335.904 |
| Both applications | 55.918 | 1189.841 | 9333.654 | 5351.208 |
| Shared source | 61.221 | 1220.410 | 9860.134 | 5537.656 |

Every native responsiveness, coverage, integrity and resource gate passes.
Individual files satisfy the unchanged 10-second limit, upload waves the
20-second limit, navigation p95 the five-second limit, and minute CPU the
80% aggregate limit. The independent checker verifies native CPU controls of
`250000 100000` and `GOMAXPROCS=3`.

The supplemental host observer exits successfully. The 149 dual-clock samples
show maximum monotonic/raw interval divergence of 0.000043344 seconds. One
strict host/guest clock window is available and healthy, while 151 triplets
are unavailable under the existing round-trip bound. This limits supplemental
host/guest clock coverage. The separate startup clock preflight passes.

The owned lab stops and releases its lease. M4-CAP-018 and M4-IO-016 satisfy
the extended acceptance gate for this explicit lab profile. Historical adverse
captures remain retained. The covering index fixes measured read amplification,
and the CPU profile fixes observed upload responsiveness in this run. The
historical 13-second stall has no uniquely established cause. Fresh-host and
deployment-specific storage/recovery qualification, independent review and
the business pilot remain open.
