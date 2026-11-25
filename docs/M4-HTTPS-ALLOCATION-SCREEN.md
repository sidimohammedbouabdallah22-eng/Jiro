# Original HTTPS screen with allocation accounting — 25 November 2026

The original 60/120/120-second baseline, separate-source abuse and shared-source
abuse schedule now has an explicit allocation mode. The historical capture
checker retains its executable pin and thresholds; the common refusal classifier
receives the correction described below. The new mode pins server
`8bf337d31fe5006707b0eb3c3dbf56912e25c1c324fc3276ae21493f451829df`
and policy `350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94`.
The gateway executable is unchanged by this work.

## Workload and acceptance

The owned WSL2 replica uses a common four-CPU, 4 GiB slice. The gateway has the
original 250-percent CPU quota and GOMAXPROCS=3. Runtime checks cover the gateway,
collector, both application relays, identity relay, Docker, containerd, six
application/database/identity containers and their populated descendant groups.
The generator and sampler inherit the common allocation. Fifteen named process
identities and memberships are checked in every sample; their limits include
the complete ancestor chain. Host-wide CPU/memory remain diagnostics.

The independent checker recomputes intervals, effective limits and memory
headroom from retained raw fields. It rejects missing/invalid captures, process
or controller changes, insufficient coverage and incomplete workflow counts.
The original navigation p95 <=2 seconds, upload-workflow p95 <=10 seconds,
60-interval CPU average <=80 percent and >=256 MiB headroom gates remain.
Actual interval lengths weight the CPU averages. Uploaded files must download
with matching bytes and be deleted through the native application API, followed
by a failed download confirming deletion. This screen's upload JSON body is
955,912 bytes; larger uploads are not qualified by it.

## Durable event evidence

Preflight found zero retained local security rows and six collector receipts.
Both databases pass quick_check. The sender's durable acknowledged totals
reconcile exactly with those six receipts; local retention and collector
retention do not require whole-table equality.

Cold captures now preserve before/after event IDs, payload digests, occurrences,
source identities and receipt totals. Every fresh sender ID must have an exact
receiver match; every prior receipt must remain unchanged. Acknowledgement
increments must equal the fresh record/occurrence counts, and per-application
status occurrence totals must equal measured gateway refusals. Foreign sources,
missing/extra/mutated receipts, pending outbox rows and nonzero write/drop/timeout
counters fail qualification. SQL TEXT and BLOB payloads are hashed as bytes.

Review also reproduced a classifier miss: response-side blocks use
`Response blocked by security policy`, while the older helper recognized only
the request-side message. The regression fails before correction and passes
after it. Application-generated HTML 403s remain distinct. Request records now
include response length and SHA-256 for diagnosis without retaining page bodies.

## Evidence and scope

The initial full capture passed all gates with 1,082 requests: 600 navigation
checks, ten upload/download workflows, 94 attack probes and 367 heavy-body
requests. All ten files passed byte verification and cleanup. The 397 measured
security occurrences reconcile as 288 fresh durable records, with the six older
receipts preserved. Both application navigation p95 values were below 20 ms;
upload-workflow p95 was 3.26 seconds. The highest weighted 60-interval CPU average
was 30.95 percent; minimum allocation headroom was 2,196 MiB. There were 298 valid
samples spanning 297.06 seconds. The follow-up capture after the classifier
correction also passes all gates:

| Phase | Requests | Navigation p95 | Upload-workflow p95 |
|---|---:|---:|---:|
| Baseline | 124 | 15.41 ms | 2.60 s |
| Separate-source abuse | 476 | 20.44 ms | 3.16 s |
| Shared-source abuse | 479 | 19.30 ms | 3.04 s |

The follow-up has 1,080 total requests including invoice selection: 600 successful
navigation checks, ten successful upload/download workflows, 93 blocked attack
probes and 366 heavy-body requests. Its 394 security occurrences reconcile as
286 fresh records; all 294 pre-existing receipts remain unchanged. The highest
weighted 60-interval CPU average is 30.76 percent, with minimum allocation
headroom of 2,184 MiB (rounded). All 302 samples are valid, spanning 301.06 seconds.
There are no write failures, queue drops or ingest acknowledgement timeouts,
and pending writes/export records drain to zero. Both databases pass quick_check.
The response-side classifier correction is covered by a unit regression; this
traffic sequence does not add a response-side attack matrix.

All 101 relevant Python tests pass on Windows, and the 15 allocation, delivery
and profile tests pass on native Linux. Negative cases include missing/altered
receipts, acknowledgement mismatch, lost historical receipts, process/controller
changes, incomplete hierarchy and invalid/sparse resource samples. Neither
application HTML 403s nor host-wide spare resources can establish a gateway pass.

Restricted evidence and exact staged-source hashes are under
`artifacts/m4-https-allocation-20261125`; `passing-r4` preserves the initial
capture and earlier failed preflights remain separate. Temporary service
overrides and the active descriptor are restored, the owned replica is stopped,
and the separate reference VM remains monitored. No old account/MFA state is
restored over current authorization.

This is a bounded lab screen, not throughput, long endurance, broad false-positive
or production qualification. No new human phone-factor sign-in or full-history
CPU competition is claimed. Next prepare an isolated semantic copy of the business
policy with 1,000 recorded revisions and an explicit fixture pin, then repeat the
HTTPS workflows while authenticated history/snapshot API reads compete inside
the same gateway quota. An unrelated CPU sidecar would not establish that API's
impact. Use the resulting envelope for longer joint endurance. M4 and
business-pilot entry remain open.
