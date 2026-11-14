# Bounded commit/journal comparison

14 November 2026. This investigation follows the retained 7.735-second commit
and two acknowledgement timeouts. Production Go code, package selection,
resource limits and the five-second acknowledgement deadline remain unchanged.
M4-IO-016 remains open; no new WAF candidate is promoted.

## Setup and safety

`build-journal-experiment.py` builds isolated DELETE/EXTRA and PERSIST/EXTRA
copies from frozen candidate `321ef2cb...`. It verifies the package and source
manifest and retains the connection-replacement safety fix. The copied
connection setup applies the prescribed mode and a one-MiB journal-size limit.
Live settings are checked before and after measurement: EXTRA (3), 4,096-byte
pages, 32,768-page main-database cap, selected journal mode and size limit.
Batching stays at ten milliseconds, queues at 256, and ACK budgets at five
seconds. Copied mode-specific assertions change only the expected journal
mode. Both Windows persistence/helper suites and all four native Linux
sender/collector package suites pass, including forced process-crash rollback,
export replay, effective settings after replacement and database-full recovery.

SQLite describes PERSIST as replacing journal deletion with header rewriting.
Its journal-size limit applies after transactions, not as a hard active-write
ceiling. [Commit design](https://sqlite.org/atomiccommit.html#_persistent_rollback_journals),
[journal limits](https://sqlite.org/pragma.html#pragma_journal_size_limit).
A retained journal can also contain old event data; access/retention and
maintenance behavior need review before changing a storage contract.

## Untraced DELETE / PERSIST / DELETE comparison

Private evidence: `m4-journal-experiment-20261114`. Each owned, idle-lab run
seeds 3,500 and 10,000 records, then measures 160 appends per profile over twenty
seconds, with pairs offered every 250 ms. Concurrent pressure writes/syncs one
MiB then waits 250 ms, using at most sixteen MiB on disk and 240 MiB written
per profile. Units remain bounded to 512 MiB and 240 seconds.

| Mode / capture | Seed | ACK p95 ms | ACK max ms |
|---|---:|---:|---:|
| DELETE / `fce78eed` | 3,500 | 19.471 | 22.856 |
| DELETE / `fce78eed` | 10,000 | 24.370 | 61.491 |
| PERSIST / `bbae0c3b` | 3,500 | 18.959 | 28.861 |
| PERSIST / `bbae0c3b` | 10,000 | 23.823 | 40.900 |
| DELETE repeat / `89482edd` | 3,500 | 22.256 | 236.424 |
| DELETE repeat / `89482edd` | 10,000 | 25.766 | 33.277 |

Independent closed-database checks reconcile 41,460 records including seeds,
960 measured ACKs, exact payloads/sequences, latest-row retention, sender and
receiver totals and empty outboxes. There are zero measured append errors,
ingest timeouts or export failures. All 467 one-MiB pressure writes verify.
Effective settings and offered schedules match, and every owned run stops.
One driver error-stage label was corrected after measurement; the frozen
copies otherwise match after newline normalization, verified explicitly.

PERSIST's before-close journals range from 37,448 to 140,048 bytes. All four
remain after close with cold zeroed headers. Sampling and the post-commit
limit do not establish a hard journal high-water bound. Existing maintenance
code refuses nonempty recovery sidecars, so these retained files are an
integration concern, not something to delete manually.

## Separate sync-count diagnostics

The initial full traced run `m4-storage-probe-83f41f22` fails its 10,000-record
setup/export-drain deadline before that profile's measurement. Its completed
3,500-record profile and failed report are retained. No deadline is extended
and that attempt is not counted as a passing comparison.

Separate, explicitly smaller traced executables run only the 3,500-record
profile in DELETE / PERSIST / DELETE order. Private evidence:
`m4-journal-experiment-trace-20261114`. Only fsync/fdatasync summary statistics
are collected, bounded to 8,192 bytes. All three captures independently verify
3,660 records, counters, sequences and payloads, with no ACK errors and empty
outboxes. Tracing substantially perturbs latency, so those timings do not size
the WAF. Counts include initialization and shutdown; subtracting the known
pressure-sync count gives an approximate normalization:

| Mode | All sync calls | Successful counted transactions | Pressure syncs | Remaining calls / transaction |
|---|---:|---:|---:|---:|
| DELETE | 2,230 | 433 | 65 | 5.000 |
| PERSIST | 2,143 | 415 | 63 | 5.012 |
| DELETE repeat | 2,070 | 401 | 60 | 5.012 |

PERSIST does not demonstrate a sync-count reduction on this stack. The modest
untraced latency differences do not establish that it fixes the multi-second
endurance tail. The straightforward PERSIST switch is not adopted.

## Narrow single-owner follow-up

A direct-SQL probe uses the same pinned Go SQLite connection policy, three
new private databases, ten inserts plus table creation per case, EXTRA and the
same page cap. Private evidence: `m4-journal-lock-micro-20261114`. A bounded
native syscall trace has no unparsed/failed sync calls:

| Profile | Journal syncs | Main DB syncs | Directory syncs | Total |
|---|---:|---:|---:|---:|
| DELETE, normal locking | 22 | 11 | 22 | 55 |
| PERSIST, normal locking | 33 | 11 | 11 | 55 |
| DELETE, exclusive locking | 34 | 11 | 2 | 47 |

All ten rows survive close/reopen in each case, synchronization remains EXTRA
and the page cap remains 32,768. DELETE/exclusive removes its journal on close;
PERSIST/normal leaves an 8,720-byte journal. A second SQLite connection is
blocked during exclusive ownership and succeeds after close. Open-call counts
are not claimed: the trace did not include the legacy `open` syscall.

SQLite documents exclusive access as reducing repeated metadata work while
preventing other connections from accessing the database.
[Exclusive-access design](https://sqlite.org/atomiccommit.html#_exclusive_access_mode).
The 55-to-47 reduction is a small direct-SQL result, not a WAF throughput,
latency or power-loss qualification. It cannot close M4-IO-016.

Next: prototype the single-owner optimization against the actual event pipeline
and validate live-inspection, checkpoint retry, graceful shutdown, cold backup,
restore and interruption contracts before any WAF candidate or long rerun.
Existing recovery fixtures read SQLite directly while services run; that
compatibility must be addressed explicitly without weakening acknowledgement
oracles. Do not pause/stop the writer before a power-cut oracle merely to make
exclusive access pass. Deployment qualification, external review and the
thirty-day business pilot remain open.
