# Policy history contention screen

On 25 November 2026, the current gateway passed a five-minute HTTPS screen on the owned WSL2 replica. The gateway ran with a 2.5-CPU quota inside the four-CPU, 4 GiB workload allocation. A separate fixture contained 1,000 linked policy revisions and 33.2 MiB of snapshots. Its active policy matched the business policy field for field apart from the revision. Older synthetic revisions carried comments to exercise decoding and hashing.

| Phase | Duration | Successful management reads | Management p95 | Navigation p95 | Upload workflow p95 |
|---|---:|---:|---:|---:|---:|
| Baseline | 60 s | 0 | — | 33.0 ms | 2.69 s |
| Full history list | 120 s | 147 | 579 ms | 20.6 ms | 2.87 s |
| Snapshot of revision 1 | 120 s | 147 | 582 ms | 18.3 ms | 2.99 s |

One authenticated reader issued requests sequentially, with a 250 ms pause after each read. Every list returned all 1,000 revisions in order with the expected parent links. The snapshot API returned the requested revision after checking its ancestry. Differences in page latency between phases are observations from one run.

All 600 page checks and ten upload/download workflows passed, including byte verification and deletion. The highest 60-interval CPU average was 26.85% of the slice. Minimum memory headroom was 2.07 GiB. All 298 resource samples were valid. Both event stores passed integrity checks, all 580 existing receipts were preserved, and there were zero new security events, write errors, queue drops or acknowledgement timeouts.

Initial preflights failed at SSO because the fixture's new policy path also changed where Jiro looks for its account file. The successful run copied that file while the replica gateway was stopped, verified the source account file hash afterward, and verified replica configuration restoration. The replica is stopped. The separate reference deployment's heartbeat was healthy after the run.

The targeted Go history and snapshot tests and 91 Python reference tests passed. Restricted evidence, including fixture and executable hashes, raw samples and the review, is under `artifacts/m4-history-contention-20261125`.

The next M4 gate is longer joint endurance with business traffic and authenticated policy reads. Keep the latency, resource, cleanup and durable delivery gates. Pilot entry remains open.
