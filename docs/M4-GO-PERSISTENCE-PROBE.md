# Actual Go persistence component investigation

## 14 November: follow-up durability correction

Current source now requires DELETE/EXTRA, with effective-setting readback.
The FULL/DELETE measurements below are historical and do not establish
last-commit retention across power loss. The selected WAF package remains
unchanged. An isolated paired-arrival comparison retains the 10-ms production
window; the 100-ms experiment increases p95 latency. Integrated stalls remain
open. [Correction and exact comparison](M4-COMMIT-STRATEGIES.md).

## 14 November: gateway sync syscall trace

The opt-in `--trace-sync` flag requires the owned short joint-I/O diagnostic.
`strace` 6.8-0ubuntu2 is installed only in the owned WSL lab; it is not a WAF
runtime dependency. An isolated attachment/fsync preflight passes before the
application run. The tracer validates the gateway executable digest, PID and
start time, attaches only to that gateway/thread group, and records only
`fsync`/`fdatasync` calls with signals suppressed. Request bodies and network
payloads are not traced. Private descriptor paths are reduced to file roles
by the analysis parser. Traced runs include observer overhead and cannot
qualify standard abuse or endurance gates.

The transient tracer has 128 MiB memory, a 600-second runtime limit, a 1 MiB
per-output-file limit and an 8 MiB capture bound. It detaches before the gateway
is stopped. Capture validates that the target identity remains unchanged and
binds every trace file to a digest. Phase samples independently retain the
actual `TracerPid`; missing attachment coverage, changed targets, incomplete
calls or mismatched hashes cannot satisfy the trace witness.

`m4-business-abuse-13132741` completes baseline, joint reference, joint I/O and
joint recovery. All native workload gates and independent diagnostic checks
pass: 3,760 requests, 64 browser sessions, 40 exact files (28,672,000 bytes),
348 identical sender/receiver records and 1,176 security occurrences reconcile.
There are zero ingestion timeouts, dropped writes or write failures. One export
failure recovers and the outbox is empty. The I/O worker performs 149 synced
MiB writes with its 16 MiB footprint. Original configuration and business state
restore, the tracer detaches, and the owned lab stops gracefully.

Thirteen trace files contain 1,355 complete sync calls, with no incomplete or
unparsed records. Core database roles form 331 repeating four-call sequences:
**journal, directory, journal, database**. There are 662 journal calls, 331
directory calls, 331 database calls and 31 calls classified as other files.
The largest observed sequence is:

| File role | Sync elapsed ms |
| --- | ---: |
| Journal | 134.860 |
| Directory | 526.501 |
| Journal | 1141.673 |
| Database | 827.813 |

Those calls total 2,630.847 ms over a 2,675.906 ms sequence. The next status
sample, 0.552 seconds after the sequence ends, reports a 2,747.706 ms maximum
commit. This timing is consistent with a flush-dominated commit in this capture.
SQL transaction boundaries are inferred from the repeated role pattern rather
than directly traced, and syscall elapsed time includes tracer effects.

| Phase | Completed sync calls | Largest sync ms | Cumulative commit maximum ms |
| --- | ---: | ---: | ---: |
| Baseline | 0 | — | 1.900 |
| Joint reference | 428 | 669.936 | 1702.118 |
| Joint I/O | 412 | 1141.673 | 2747.706 |
| Joint recovery | 476 | 586.852 | 2747.706 |

Remaining calls occur outside measured phases. The baseline has no new blocked
security records, so its zero in-phase sync count is not a disk-capacity claim.
This successful diagnostic does not reproduce or erase the earlier 7.141-second
commit/six-timeout failure or the separate baseline failure. No journaling,
acknowledgement deadline, WAF runtime, policy or durability setting changes.

All 149 focused Python checks pass. Seven fabricated trace/qualification claims
are rejected, and historical untraced short-run evidence still verifies. The
private analysis script binds raw input hashes and uses the frozen parser.
M4-IO-016 remains open. Next: compare crash-safe commit/batching strategies under
the same I/O pressure, retaining durability, bounded storage, export idempotency,
backup/restore and rollback requirements before selecting a runtime change.


## 14 November: integrated joint-application I/O diagnostics

The new opt-in `--joint-io-screen --abuse-seconds 60` mode runs four fixed
one-minute phases: baseline, joint reference, joint I/O, and joint recovery.
The three joint phases use the same applications, abuse peers and policy limits.
This mode cannot claim standard abuse/endurance qualification. It requires the
owned WSL fixture and rejects extended or shared-duration overrides.

One synthetic worker offers at most four synced MiB writes per second, waits
250 ms after each completed sync, reuses a 16 MiB file, stops on request or a
90-second ceiling, and has a hard 120-second systemd unit limit. Process/cgroup
I/O, pressure and storage counters use the same guest monotonic clock. Host disk
counters and bounded host/guest anchors align observations. Browser reports
retain an epoch wall anchor. Status projection stores allowlisted error classes
and numeric counters only; it never retains arbitrary error text, credentials,
URLs or paths. A bare local deadline remains explicitly ambiguous between a
local outbox read and a receipt checkpoint.

**First run `m4-business-abuse-d8f81f32` fails.** Baseline and joint reference
meet browser, integrity, responsiveness, schedule and CPU gates. The reference
already has two recovered export failures before synthetic I/O starts.
During I/O, six ingestion acknowledgements time out and maximum commit time
reaches 7,141.281 ms. The worker performs 155 synced MiB writes; its slowest
sync is 3,759.229 ms. Host disk counters peak at 93.393 ms per transfer and queue
depth sixteen. The reconstructed first-minute slice CPU is 52.25%, with about
2.17 GB peak slice memory. This does not qualify the failed phase.

The raw browser completes all four I/O waves, but the persistence gate rejects
the phase before recovery can run. Independent closed-capture checks reconcile
2,673 requests and all 739 security occurrences across 175 identical sender/
receiver records, including sequences and six sender totals. The outbox is
empty. All 30 new files pass the native hash/readback check. Event accounting
success does not erase the six acknowledgement failures or qualify latency.

The serial exporter remains at send-attempt count 42 while failures increase by
five across an observed plateau. At most one send can have been in flight at
plateau entry, so at least four additional failures must originate from local
outbox loading. `ExportStatus` protects the error/failure snapshot, attempts
increment before each send, and there is one exporter loop. This is a
conservative inference from code and counters, not an exact classification of
all eight export failures. The selected store uses one database connection;
a slow committing writer can therefore hold local outbox reads behind it.

**Identical repeat `m4-business-abuse-b7d8e645` fails its baseline.** Two
PrestaShop login navigations receive 502 responses and browser timeouts before
any synthetic pressure starts. CPU remains below its budget, while host disk
counters peak around 599.978 ms per transfer and queue depth thirteen. The
baseline gate correctly stops the run; no pressure/recovery result is claimed.
Its 542 captured requests and two corresponding upstream-error event records
reconcile across sender and receiver. It has zero ingestion timeouts. This
repeat cannot serve as a controlled recovery comparison.

Both runs retain their failed results, restore application configuration and
stop the owned lab gracefully. False completion claims are rejected; they lack
required restoration/completion evidence. The diagnostic witness validator also
has a synthetic positive test and eight rejection cases. Historical retained
short-run evidence still verifies. All 144 focused Python checks and five Node
harness checks pass in the reviewed source. No WAF runtime, rules, journaling,
acknowledgement deadline or durability setting changes.

M4-IO-016 remains open. Next: trace actual gateway sync/commit syscalls and the
local outbox-read wait under this workload, including a no-pressure baseline,
before selecting a runtime fix. Host variability and the failed reference
comparison prevent attributing the full failure uniquely to the synthetic
writer or declaring the earlier long-run failure resolved.


## 14 November: retained spike correlation and controlled contention

The full-run raw hashes in `m4-business-abuse-3bf23102` re-verify before analysis.
Coarse counter-increase windows show guest I/O stalls rising through roughly
24–39% of elapsed time as commit maxima grow from 0.95 to 1.74 seconds. Around
the 4.602-second maximum, guest full-I/O stall time is about 30%, CPU pressure
avg10 peaks at 1.6%, and memory pressure is zero. Host disk counters reach
55.059 ms per transfer and queue depth nine. Three export failures appear in
that observed window, and one follows later; all recover in the complete run.

These are bounded observation windows, not exact transaction timestamps. The
counter records the largest completed commit, so its first observed increase
can lag the actual write. Host counters cover only part of the run. Collector
process I/O does not advance in the peak window, but this cannot establish
which export stage failed: the auxiliary sampler did not retain `last_error`.
Export-load and checkpoint operations have their own two-second contexts while
the HTTP client defaults to five seconds. Do not classify all four failures as
HTTP timeouts from the failure counter alone. No matching targeted storage
warning events were found in the readable Windows System log; that narrow
observation does not rule out disk contention or hardware problems.

The diagnostic helper now supports `--io-pressure`, enabled by the driver's
`--component-io-pressure` option. One random synthetic file is rewritten and
synced, with at least 250 ms after each completed sync, no catch-up bursts,
a 16 MiB footprint and at most 240 MiB written per profile. The owning systemd
unit retains its hard 240-second runtime and 512 MiB memory bounds inside the
owned four-CPU/four-GiB slice. Business services remain stopped. Commit maxima
before measurement are recorded separately; a large seeding maximum must not
be attributed to measured contention. The final maximum includes flush/export
drain; its increase flag is named `commit_max_increased_after_seeding` in the
reviewed helper. Retained native snapshots use the earlier field name but the
same before/final counter values. Event append timestamps allow overlap
analysis on the same monotonic clock. Runtime persistence code, FULL/DELETE,
five-second ingestion deadline, retention and export semantics stay unchanged.

An initial comparison is retained separately. Review caught catch-up pacing in
the observer and corrected it before the final comparison. Final build
`m4-io-contention-bf344fdb` uses the same candidate persistence packages, verified
byte for byte. Three fresh owned-lab runs use identical component binaries:

| Mode | Seed records | ACK p95 ms | ACK maximum ms | Seed / final commit maximum ms |
| --- | ---: | ---: | ---: | ---: |
| Idle before | 3500 | 18.214 | 46.267 | 18.646 / 37.271 |
| Idle before | 10000 | 28.736 | 419.999 | 337.615 / 409.646 |
| Bounded I/O | 3500 | 19.769 | 329.455 | 408.961 / 408.961 |
| Bounded I/O | 10000 | 26.875 | 44.625 | 320.233 / 320.233 |
| Idle after | 3500 | 17.777 | 24.285 | 1221.792 / 1221.792 |
| Idle after | 10000 | 24.603 | 34.939 | 305.160 / 305.160 |

Each profile measures 160 acknowledged records after seeding. The I/O profiles
perform 77/78 synced MiB writes; minimum start gaps exceed 253 ms. A 329.455 ms
ACK overlaps a 341.326 ms synthetic file sync. Pressure is not a unique cause:
an idle comparison has a larger measured ACK tail, and idle-after has a large
seeding tail. These short component runs do not reproduce the multi-second
application failure or qualify a deployment's disk capacity.

All six runs, including the initial comparison, have independently checked
closed database captures: canonical payloads, sequence ordering, latest-10,000
retention, six sender totals, collector totals and empty outboxes reconcile.
Each comparison receives 3,660 and 10,160 records, retaining 10,000 locally in
the latter profile. There are zero ingest timeouts, append failures or export
failures. Pressure-file readback is verified by the helper; the independent
capture verifier checks the database archives, not those pressure files.
Five Go helper tests, Go vet and eight Python storage-tooling checks pass.

M4-IO-016 remains open. Next: a short integrated joint-application comparison
under controlled I/O, with bounded redacted export-error sampling and aligned
host/guest timing. Preserve the prior failed endurance capture; do not change
journaling, deadlines or Windows security settings from this correlation.


The extended joint-browser run still fails M4 qualification. Its 12.31-second
commit tail and five ingest acknowledgement timeouts are not resolved by the
following short component observations. [Failure](M4-EXTENDED-ENDURANCE.md).

## Exact code and diagnostic scope

`tools/eventstore-probe` links the actual event-store/export and collector
packages. Their non-test Go source files match the selected failed candidate
byte-for-byte. A separate Linux/amd64, CGO-disabled binary is built with Go
1.27.3, recording source/module hashes and its executable SHA-256. No WAF runtime
or production schema/journaling setting is changed. The component reports
SQLite 3.54.1; the Python-SQLite idle baseline is a separate implementation.

The owned-lab driver verifies the binary transfer and runs it in a bounded
512-MiB service in the existing four-CPU/four-GiB slice. Jiro and application
containers stay stopped. The helper binds its receiver only to an explicit
loopback address and uses a new random in-memory token, omitted from reports.

Each new profile seeds 3,500 or 10,000 fixed synthetic records using 32 bounded
concurrent acknowledged writers. It drains seed export, then runs eight paced
producers for 20 records each, measuring 160 acknowledgements per profile.
It retains the actual five-second ingest deadline, FULL/DELETE durability,
normal export retry/ACK verification, 128-MiB database budgets and 10,000-row
local retention. The collector's expected complete history is verified too.
Per-second process I/O and guest I/O-pressure observations are retained.

These are component-only diagnostics. They omit Coraza inspection, real browser
sessions, business databases, container/process separation and the sustained
full application workload. They cannot certify business capacity or close M4.

## Observed comparisons, 13 November 2026

Idle run `m4-storage-probe-215747ab` and publication-contention run
`m4-storage-probe-cb6cb0ae` both complete and stop the owned lab normally.
The second run writes a six-MiB synthetic Windows artifact once every 15 seconds:
four publications complete in 2.36–3.27 ms. This reproduces a publication pattern,
not the original browser's full execution or a 45-minute mixed workload.

| Comparison / seeded rows | ACK p95 ms | ACK maximum ms | Lifetime commit maximum ms |
| --- | ---: | ---: | ---: |
| Idle / 3,500 | 20.960 | 23.533 | 36.523 |
| Idle / 10,000 | 31.575 | 44.298 | 330.346 |
| Artifact contention / 3,500 | 20.286 | 25.420 | 26.375 |
| Artifact contention / 10,000 | 30.169 | 83.068 | 303.914 |
| Capture-integration repeat / 3,500 | 19.707 | 308.579 | 298.174 |
| Capture-integration repeat / 10,000 | 29.280 | 351.352 | 341.007 |

There are zero append errors and ingest timeouts in all six profiles. Commit
maxima include seed preparation; measured ACK samples cover the paced phase.
The integration repeat retains larger sub-second tails. None reproduces the multi-second endurance failure.

Closed databases are captured privately after execution. Separate Python/SQLite
verification checks capture hashes, SQLite integrity, every synthetic payload,
collector digests including occurrence counts, local/receiver sequence equality,
exact latest-row retention, empty outboxes, all durable totals and raw latency
quantiles. Each comparison accounts for 3,660 and 10,160 received records; the
second local store retains the newest 10,000 as configured. No intentional
retention is mislabeled as a lost export record. Original result files remain
unchanged. The driver now captures closed component databases before shutdown.

At 10,000 seeded rows, measured process logical reads grow by about 2.9 GB over
the sampled interval; physical reads remain zero in those observations. The
row-budget table scan is therefore a scaling concern worth profiling, not proof
that physical reads caused the original stalls. No covering index or production
journal change is promoted from this result.

The integration repeat `m4-storage-probe-fcbcdd27` also verifies automatic closed
database capture before lab shutdown, with separate payload/sequence/total
checks. All 132 focused Python checks, three Go helper tests and Go vet pass.
These remain diagnostic checks rather than M4 exit evidence.

## Reproduction and evidence limits

Build the helper with the recorded Go toolchain and Linux/amd64 target, with
CGO disabled, workspace mode off and module changes disallowed. Verify relevant
core source against the selected candidate before claiming equivalent code.
Then use the explicitly owned idle WSL fixture on Windows:

```sh
go test ./tools/eventstore-probe
go vet ./tools/eventstore-probe
python scripts/diagnose-owned-storage.py --manifest OWNED_FIXTURE --component-binary HASHED_LINUX_COMPONENT
python scripts/diagnose-owned-storage.py --manifest OWNED_FIXTURE --component-binary HASHED_LINUX_COMPONENT --artifact-contention
```

The runtime module replacement and dependency pins must remain explicit. A
helper executable is not a new WAF release or proof of reproducible release
provenance. The lab owner can alter local evidence; no independent security
review or physical-host attestation is claimed. All diagnostic qualification
flags remain false.

Targeted regressions exercise the real local pipeline and corrupted receiver
rejection, existing-directory/bounded-input refusal and deterministic synthetic
content. The driver retains ownership guards and bounded artifact-pressure
writes. Recovered export attempts do not erase retained ingest failures.

Next: instrument full-browser report serialization/publication and shutdown,
and capture relevant process/cgroup/host I/O during a controlled joint workflow.
Use that evidence to locate the integrated failure before changing runtime,
schema, journaling, deadlines or acceptance budgets. The full extended sequence,
including its unexecuted 30-minute shared-source phase, still needs to pass.
