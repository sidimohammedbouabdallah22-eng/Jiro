# Actual Go persistence component investigation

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
