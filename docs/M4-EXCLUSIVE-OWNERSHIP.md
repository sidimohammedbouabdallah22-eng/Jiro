# Exclusive event-database ownership qualification

This is an M4 storage-latency candidate, not a release or endurance pass.
The previously selected lab package remains unchanged.

The event store and reference collectors already hold a process-lifetime file
lease and use one pooled SQLite connection. The candidate also sets and reads
back `locking_mode=EXCLUSIVE` on every physical connection. Startup fails closed
if SQLite does not retain it. DELETE journaling, EXTRA synchronization, the
five-second acknowledgement budget, queue/page/cache limits and wire protocol
remain unchanged. There is no deployment switch to relax durability.

Keeping SQLite ownership between transactions may reduce journal/directory
metadata work. The earlier direct-SQL probe measured 55 versus 47 total sync
calls over ten inserts plus creation; this does not establish an application
latency improvement. See [journal experiments](M4-JOURNAL-EXPERIMENT.md).

## Compatibility contracts

- Live event inspection uses the owner's authenticated events API. Foreign
  SQLite reads and writes are refused while the database is owned.
- Maintenance backup, restore and independent database inspection require the
  owning services to stop and release their leases. A clean close must leave
  a database usable by an independent connection without a journal sidecar.
- Failed checkpoint commits retain export receipts for replay. A retryable
  commit error must not acknowledge an event before the successful commit or
  duplicate its retained row/accounting.
- Connection replacement reapplies exclusive ownership and the complete
  existing safety policy.

## Recovery oracle and interruption method

The pre-interruption oracle now paginates the authenticated events API while
the gateway continues running. Event hashes canonicalize JSON and remove only
the API-added row sequence. Host-side oracle files are flushed and fsynced
before fault injection. No writer stop or pause constructs this oracle.

The old live-SQL trigger injector is incompatible with exclusive ownership.
An initial polling-only attempt missed the brief hot-journal window and was
rejected before any power cut. That failed setup is retained. The replacement
fixture attaches strace only to the identified gateway after the oracle is
fsynced, delays real fsync/fdatasync entry by one second, and waits until every
gateway thread is attached before issuing the test request. It does not replace
syscall results or alter the binary. The tool's version and executable hash
are retained. This is fault injection, never a performance measurement.
[strace delay injection](https://github.com/strace/strace/blob/master/doc/INTERNALS.md#fault-injection).

An owned-VM watcher then observes SQLite's valid hot-journal magic, freezes
the identified gateway PID, and checks the header again after it stops. The
host must also see its HTTP request still unacknowledged before cutting VM
power. Retained zero-filled journals are not accepted as active transactions.
The watcher checks that every gateway thread is stopped, and detaches its own
tracer and resumes the same process on timeout or termination if the host
abandons the cut. An abandonment preflight must finish the pending attack with
403 and serve a clean request before the three interruption checks begin.
It validates the owned fixture path, VirtualBox environment
and running executable before sending signals.

After recovery, services may stop for independent read-only integrity checks
and exact local/receiver payload comparison. This happens after the fault;
it cannot make the pre-cut acknowledgement durable. VM power-off is a
functional recovery rehearsal, not physical storage power-loss certification.

## Qualification status

Focused store/collector/connector tests pass, including replacement,
foreign-access refusal, cold reopen and checkpoint retry. The first full
Windows build exposed two older tests that assumed foreign live SQL access;
that failed immutable snapshot is retained. Updated audit-chain inspection
closes the receiver first. Gateway coverage checks foreign-lock refusal and
continued inspection; a separate store test preserves the early-ACK/retry
contract with an injected retryable commit error.

Native Linux qualification of the second snapshot exposed a cancelled startup
rollback retaining exclusive ownership after Open returned an error. The fix
pins each transaction's physical connection until rollback finishes, before
releasing its pool slot or process lease. Startup cleanup then passes ten
consecutive native Linux runs; collector cancellation/close passes ten Linux
and five Windows runs. The failed snapshot remains retained.

Fourteen recovery-fixture tests pass, including live-API-only oracle creation,
pagination/cursor validation, restoration of services after a failed cold
inspection, rejection of zero-filled journal headers, whole-process freeze
checks and bounded cleanup of the owned tracer.

15 November 2026: the third snapshot passes the abandonment preflight and all
three VM interruptions, recovering acknowledged rows/audits in approximately
41 seconds each. Replacement backup then correctly refuses a nonempty journal;
the combined rehearsal fails and remains retained. A diagnostic shows a
zero-header journal and a SIGTERM exit, not a clean application exit.

A deterministic actual-package regression fills the startup log pipe, waits
for an authenticated health response, then sends SIGTERM before unblocking
logging. All three attempts on that snapshot exit with signal 15. A separate
probe leaves a 512-byte journal. The server registered termination handling
after starting listeners and logging readiness. The correction registers it
before opening durable state, so an early stop follows the normal cleanup
path. Replacement qualification now also requires systemd to report a normal
exit with status zero before attempting backup. No journal guard is removed.

The fourth snapshot does exit normally, but its full VM rehearsal still fails
replacement backup: a 37,448-byte zero-header journal remains. That separates
the shutdown race from a second cleanup issue. A focused fixture seeds an
already invalidated journal, reopens without changing rows, and closes; the
old code reproduces the same maintenance blocker. Startup now always writes
the existing schema version in its transaction, letting SQLite take ownership
of and retire that journal on close. The change preserves schema version 2
and all event payloads. Cold-journal, hot-recovery and cancelled-startup checks
pass three times each on Windows and Linux. No sidecar is manually deleted.

The collector also registers termination handling before opening storage.
The packaged Linux startup regression covers both programs with blocked
logging. Closed workload evidence capture now rejects nonempty or nonregular
journal/WAL/SHM sidecars before archiving either database; three focused guard
tests pass, including retention of rejected evidence.

## Current exact-package result

Candidate `rule-candidate-m4-exclusive-v5-20261115`:

- Package SHA-256: `66cd7d28a9671500ad3804dc857a8756bb63f23f7a5d925b0dc2494305bc3d14`.
- Gateway SHA-256: `bf70a5385be820ea40a87bc5cb2cb9c72d2cce6e8556cc1764c1a31f765b1956`.
- Windows and native Linux full suites/vet pass; all 5,193 real CRS cases pass
  on each platform without exclusions. The native sequence also runs both
  packaged startup/shutdown regressions, three attempts per program.
- Both packaged programs pass three blocked-log startup/shutdown checks each.
- Combined recovery `m2-operational-56b2694d` passes against the previous
  `321ef2cb...` package: injector abandonment, three interrupted writes,
  replacement backup/restore, rollback and five authentication proofs.
  Recovery takes 53.72, 43.51 and 45.71 seconds. Replacement independently
  verifies 13 event records and 138 audit records; newer revision 7 rolls back
  to recovery-point revision 2. Its pre-backup gateway exit is normal/status 0.
- An independent checker verifies both actual package inputs, pre-cut oracle
  counts, frozen harness hashes and the stopped VM. This is one combined run
  on one VM, not two independent runs or a fresh host.
- The untraced four-phase, 60-seconds-per-phase I/O screen
  `m4-business-abuse-e8784577` passes independent verification: 3,695 requests,
  64 sessions, 40 new files/28,672,000 bytes, and identical sender/receiver
  accounting for 346 records representing 1,108 occurrences. All 1,540 earlier
  files/1,103,872,000 bytes also verify. There are zero ingestion timeouts,
  queue drops, write failures or export failures, and the outbox drains empty.
  Maximum observed commit is 331.704 ms. Baseline, joint reference, I/O-pressure
  and recovery phases all complete; cold capture accepts no nonempty sidecars.
  This is a short diagnostic, not an extended endurance qualification or a
  deployment latency guarantee.

The full 76-minute follow-up `m4-business-abuse-2fab4f73` completes with zero
ingestion timeouts, drops, write failures or export failures. Independent
verification reconciles 72,280 requests, 618 new exact files and 23,587
occurrences in 7,153 identical sender/receiver records; the outbox is empty.
Maximum commit is 2,264.155 ms. Workflow and delivery checks pass, but one
shared-source CPU minute reaches 81.198%, above the fixed 80% headroom limit.
The CPU-reserved short follow-up passes, but extended repeat `3ba3da30` fails
joint drain with four ACK timeouts and a 13.198-second commit. All 11,859
occurrences in that capture reconcile across identical sender/receiver records,
and all 376 completed uploads verify. The shared-source phase does not execute.
I/O pressure overlaps the timeout bracket while CPU remains below budget.
Full endurance remains open and requires a further storage-latency correction.
[Full result and limits](M4-EXTENDED-ENDURANCE.md).

The selected historical package remains unchanged. Deployment, physical
power-loss and business-pilot gates remain open. Earlier failed endurance
results remain adverse evidence; the new result does not erase them.
