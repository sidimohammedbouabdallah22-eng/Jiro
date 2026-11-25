# Policy history endurance on the business replica

The nine-minute HTTPS run passed on the owned WSL2 replica with the same pinned
gateway and 1,000-revision fixture as the [five-minute screen](M4-HISTORY-CONTENTION-SCREEN.md).
The workload used the existing four-CPU, 4 GiB shared allocation and 2.5-CPU gateway quota.
The nine-minute duration leaves time for cleanup within the existing 600-second
sampler budget.

| Workload | Duration | Authenticated reads | Read p95 | Navigation p95 | Upload workflow p95 |
|---|---:|---:|---:|---:|---:|
| Baseline | 60 s | 0 | — | 13.77 ms | 2.65 s |
| Full history list | 240 s | 295 | 587 ms | 19.05 ms | 2.86 s |
| Snapshot of revision 1 | 240 s | 295 | 583 ms | 18.81 ms | 2.86 s |

Each management phase used one authenticated reader. Recorded request starts
spanned at least 95% of each phase and no gap exceeded ten seconds. All 1,080
page checks and all 18 upload/download workflows passed. Every uploaded file
passed byte verification and deletion. The gateway served 1,117 business requests
including invoice selection.

All 538 resource samples were valid. The highest weighted 60-interval CPU average
was 26.43% of the slice, and minimum memory headroom was 2.10 GiB. Both event stores
passed integrity checks. All 580 prior receipts were preserved, and the legitimate
workload produced zero security events, write failures, queue drops or
acknowledgement timeouts.

The replica's original settings were restored and the replica stopped.
The separate reference deployment was healthy and sent a heartbeat after the run.
Host free space was approximately 16.7 GiB. The executed harness, source hashes
and raw captures are retained under `artifacts/m4-history-endurance`.

The next gate is a longer combined soak with both types of management read in the
same workload and sampler coverage sized for the full run. M4 and pilot entry remain open.
