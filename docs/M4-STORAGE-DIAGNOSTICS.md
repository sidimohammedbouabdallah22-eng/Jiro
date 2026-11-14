# Idle storage timing investigation

The longer joint-abuse failure retains five ingest acknowledgement timeouts,
a 12.31-second maximum commit and high guest I/O pressure. Its records and files
reconcile, but the extended profile remains unqualified. The cause is still
unproven. [Failed run](M4-EXTENDED-ENDURANCE.md).

## Controlled idle measurements, 13 November 2026

The owned lab is initially stopped. The diagnostic checks the registered WSL
storage directory, obtains the existing qualification lease, verifies its
ownership marker, and refuses a running WAF or application containers. It makes
no changes to policies, production database modes, Windows security, hypervisor
settings or global WSL configuration. It stops only the owned distribution it
started and retains cleanup/failure evidence. The host reports a healthy SATA
SSD; that status is not a latency or durability qualification.

`m4-storage-probe-86fcd0b7` measures explicit file flushes, SQLite FULL/WAL and
normal artifact publication. Since the real event stores use DELETE journaling,
`m4-storage-probe-849d5dae` adds FULL/DELETE as the relevant comparison. Both
complete and stop the owned lab normally, with no WAF process or running
application containers. Original sources and per-operation samples are retained.

The second capture has 64 four-KiB flushed writes, 64 transactions per SQLite
mode and eight publications of a roughly six-MiB synthetic JSON artifact:

| Path and operation | p95 ms | Maximum ms |
| --- | ---: | ---: |
| Windows fsync | 48.573 | 335.262 |
| Windows SQLite FULL/DELETE | 122.650 | 370.787 |
| Windows SQLite FULL/WAL | 1.100 | 2.075 |
| Windows artifact publication | 1.692 | 1.822 |
| Owned Linux fsync | 20.818 | 74.330 |
| Owned Linux SQLite FULL/DELETE | 5.591 | 66.640 |
| Owned Linux SQLite FULL/WAL | 2.401 | 64.298 |
| Owned Linux artifact publication | 1.785 | 4.072 |

These short idle samples do not reproduce the multi-second failure. The first
capture also differs in tail latency, illustrating that a few idle samples do
not establish a stable operating envelope. Python's SQLite driver and these
small fresh databases do not reproduce Jiro's Go driver, event/export schemas,
aged databases, multiple processes, sustained load or failure conditions.
WAL is a diagnostic comparison only: changing production journaling to obtain
a faster result is not authorized by this evidence.

The normal artifact writes flush the language buffer and close normally; they
do not request durable fsync, matching the type of publication the browser
harness uses. They are separate from the explicit flushed-write test. File
readback and database integrity/row-size checks verify the synthetic operation,
not storage-controller honesty or survival of arbitrary power failure.

An in-memory query-plan inspection of the failed event database finds its
existing time index used for retention, but the row-budget count/sum scans the
event table. A hypothetical size-covering index changes that plan. No production
schema was changed. This is a scaling hypothesis requiring actual-driver
measurement, not an explanation of the observed stalls.

A final repeat `m4-storage-probe-0a2e3a9a` verifies the transferred Linux probe
source hash before execution. Linux FULL/DELETE peaks at 40.22 ms and Windows
at 5.37 ms; the original tail latencies remain retained. Its latency summaries
are recomputed from raw samples, and Windows file bytes/SQLite contents verify.
The idle observations remain diagnostic only. All 131 focused checks pass.

The actual Go persistence packages now have separate seeded-row and timed
artifact-publication observations. Those also do not resolve the failure.
[Component investigation](M4-GO-PERSISTENCE-PROBE.md).

## Reproduction and boundaries

On the Windows development host with the explicitly owned idle WSL fixture:

```sh
python scripts/diagnose-owned-storage.py --manifest OWNED_FIXTURE
python -m unittest discover -s scripts -p test_storage_probe.py
```

The probe writes only new diagnostic directories. It requires free space, caps
operation counts, uses a soft per-stage budget and supervised process/service
deadlines, and retains small files for inspection. A stuck flush can exceed a
soft operation deadline; the outer supervisor remains necessary. Linux runs in
the existing bounded lab slice. Diagnostics always report qualification false.

Seven focused regressions cover real writes/SQLite, existing-directory refusal,
flush failure, busy/unverified Linux rejection, read-only idle preconditions and
registered-storage ownership checks and bounded artifact-publication controls. No result starts or qualifies a pilot.

Next: instrument full-browser serialization, publication and shutdown, plus
relevant process/host I/O during a controlled joint workflow. The actual Go
component comparisons are retained separately and have not reproduced the
integrated stall. Correct the measured cause, pass a short joint screen and
repeat the full extended sequence. Require EXTRA for DELETE-mode durability (M4-DUR-001); keep acknowledgement
budgets, latency and headroom requirements unchanged. Independent deployment,
review and pilot gates remain open; personal manual testing stays deferred.
