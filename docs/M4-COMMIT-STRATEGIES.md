# Commit strategy comparison and durability correction

14 November 2026. M4 remains open. This component comparison does not close
the integrated application acknowledgement stalls (M4-IO-016).

## Durability correction

SQLite documents that DELETE/FULL can lose the newest committed transaction
across a power failure on some filesystems. EXTRA additionally syncs the
directory after journal deletion. Earlier process termination tests establish
recovery from process failure, not a power-cut guarantee.
[Official synchronization contract](https://sqlite.org/pragma.html#pragma_synchronous).

Current event-store and collector source now requires DELETE/EXTRA and reads
back the effective connection settings, failing startup on a mismatch. The
five-second acknowledgement deadline, ten-millisecond batch window, row/page
limits, transactional outbox and collector protocol remain unchanged. Two
regression tests first failed against the prior source (effective level 2),
then passed with effective level 3. M4-DUR-001 tracks package requalification
and deployment power-loss evidence. EXTRA still depends on correct filesystem,
virtualization and storage flush behavior.

The selected lab package is unchanged, SHA-256
`d8414dc620a25eb5336c119a2b3a73cd96dc51be5629f7230c23c816cdecde64`.
It still uses FULL. Historical package results must not be presented as tests
of the corrected source.

## Bounded comparison

`build-commit-experiment.py` creates three isolated module copies from the
selected candidate's frozen source. It changes only the prescribed pragma and
batch-window anchors and adds diagnostic live-connection readback methods.
No experimental setting is exposed in the WAF configuration. These helper
executables are neither release candidates nor byte-identical WAF executables.

The sequence is FULL/10 ms, EXTRA/10 ms, EXTRA/100 ms, EXTRA/10 ms. Each run
uses an idle owned WSL lab and two profiles: 3,500 and 10,000 seeded records,
followed by 160 measured appends in 20 seconds. Offered arrivals are pairs at
250-ms intervals. Sender and receiver databases each retain a 128-MiB page
cap; the queue is 256 and the acknowledgement budget five seconds. Concurrent
pressure writes and syncs one MiB, then waits 250 ms: at most four MiB/s offered,
16 MiB on disk and 240 MiB written per profile. Actual pressure is slower when
flushes stall. The unit has a 512-MiB memory and 240-second wall-clock limit.

Private evidence set: `m4-commit-strategies-cf29ba76`. Closed database captures
are independently checked for canonical payloads, hashes, sequence continuity,
latest-10,000 retention, all six sender totals, collector totals and empty
outboxes. Additional verification binds executable/source hashes, effective
settings, paired schedules, raw latency percentiles and pressure pacing.

| Setting / capture | Seed | ACK p95 ms | ACK max ms |
|---|---:|---:|---:|
| FULL/10, `2ac1722d` | 3,500 | 20.919 | 342.023 |
| FULL/10, `2ac1722d` | 10,000 | 25.168 | 35.770 |
| EXTRA/10, `ebff48ec` | 3,500 | 20.520 | 209.701 |
| EXTRA/10, `ebff48ec` | 10,000 | 25.840 | 198.694 |
| EXTRA/100, `14bbad79` | 3,500 | 110.966 | 111.899 |
| EXTRA/100, `14bbad79` | 10,000 | 118.654 | 124.929 |
| EXTRA/10 repeat, `85c3e04b` | 3,500 | 20.899 | 23.843 |
| EXTRA/10 repeat, `85c3e04b` | 10,000 | 25.890 | 276.266 |

All eight profiles reconcile: 55,280 records including seeds, 1,280 measured
appends, zero ingestion timeouts, append errors or export failures, and empty
outboxes. The 620 one-MiB pressure writes verify their final files. Each owned
lab run stops cleanly. These are short sequential observations on one host;
different maxima do not establish a performance ranking. There are no direct
transaction-count measurements, so fewer flushes are not claimed.

The 100-ms window increases p95 latency without evidence that it resolves the
integrated stall. Keep the production window at 10 ms. WAL is not selected:
its checkpoint, backup and reader-pinning bounds need separate design and
qualification. [SQLite WAL checkpoint limitations](https://sqlite.org/wal.html).

## Source validation

All project Go packages pass on Windows, with vet. The explicit project scope
is `./cmd/... ./internal/... ./tools/... ./ui/...`: unscoped discovery in the
private workspace also encounters historical artifact modules and is not a
valid way to test only the current source. That failed discovery log is kept.
The current-source event-store and collector Linux test binaries pass in the
owned bounded lab: 27 tests pass, including effective EXTRA readback,
hot-journal process-crash rollback, forced export-crash replay, and
database-full recovery. Two subprocess-only helpers skip in the parent run.
The lab stops cleanly. These tests use the corrected source, independently of
the experimental binaries; they still do not simulate power loss.

The reviewed Windows Python suite passes 175 checks with one expected skip;
two Linux-only modules requiring `pwd` are excluded from that platform scope.
Unscoped Windows discovery and an unsuitable stdin-based multiprocessing
launcher fail and remain retained as harness evidence. The final run uses
the standard `python -m unittest` launcher. Five altered claims (qualification,
binary identity, effective mode, offered schedule and pressure accounting) are
independently rejected. The source-only publication scan reports zero findings.

Next: check settings across connection replacement, package the EXTRA correction,
run native release/CRS and recovery checks,
then the short integrated I/O screen and full extended application endurance
sequence without relaxing budgets. Deployment power-loss testing, independent
review, recipient delivery and the actual thirty-day pilot remain open.

Follow-up: connection replacement resets more than synchronization; the shared
connector correction and its distinct package are tracked in
[connection replacement qualification](M4-CONNECTION-POLICY.md). The comparison
above remains historical evidence for its frozen helper executables.
