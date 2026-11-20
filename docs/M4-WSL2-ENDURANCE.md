# WSL2 business-fixture endurance replay

20 November 2026. Following the [bounded screen](M4-WSL2-REPLAY.md), the owned
WSL2 lab completes the established endurance sequence: a sixty-second baseline
followed by four five-minute adverse phases. These exercise ERP abuse,
storefront abuse, both applications simultaneously, and both applications
sharing the legitimate browsers' TCP source. This is 21 minutes of scheduled
workload, not a continuous-availability pilot.

The package, cached application fixtures and controls match the bounded replay:
four-CPU/four-GiB service slice, gateway CPU quota 250%, GOMAXPROCS=3, existing
shared-NAT limits and Dolibarr upload-route body reservation. No core code,
durability setting or policy limit is changed to obtain this result.

## Independently verified results

| Phase | Navigation p95 | File workflow p95 | Mean aggregate CPU |
|---|---:|---:|---:|
| Baseline | 1.172 s | 3.320 s | 23.68% |
| ERP abuse | 1.226 s | 3.479 s | 24.57% |
| Storefront abuse | 1.378 s | 6.433 s | 46.30% |
| Combined abuse | 1.161 s | 5.198 s | 49.18% |
| Shared-source combined abuse | 1.268 s | 7.429 s | 51.81% |

All phases pass the native browser, integrity, observation-coverage and resource
checks. Every phase also passes the separately retained two-second navigation
p95 assessment. The highest measured sixty-second aggregate CPU window is
64.06% of the four-CPU allocation, below the existing 80% budget. These are
workload measurements, not guarantees for another deployment or traffic mix.

The retained evidence checker independently verifies 19,379 captured requests,
336 browser sessions and 178 uploads of 700 KiB each. All 127,590,400 uploaded
bytes pass hash verification. Sender and receiver evidence reconcile 1,763
durable records representing 5,918 security-event occurrences, with an empty
export backlog and spool. There are zero ingest timeouts, queue drops, failed
writes, write retries or export failures. Business-state checks, policy
restoration, owned cleanup and lab shutdown pass.

The maximum write-attempt duration is 1,913.049 ms, compared with 318.258 ms in
the short screen. The metric includes the complete write attempt and scheduling
time; it is not an isolated fsync measurement. No timeout or retry accompanies
this maximum. Its cause is not established, and no durability weakening or
timeout increase is justified by this run.

## Evidence and disposition

Restricted captures are under artifacts/m4-business-abuse-a3bdbf06. The plan,
sampled host disk/reference observations and hash-bound review are under
artifacts/m4-wsl-endurance-20261120. The native independent checker reports
endurance_profile_qualified=true. The owned lab lease is released and the
distribution is stopped. The functional recovery reference remains healthy.
Approximately 27.27 GiB is free after capture; no new VM disk is created.

This result qualifies this synthetic HTTP Chromium/API fixture profile only.
It does not replay the current recovered HTTPS/Keycloak deployment and does not
close that deployment's original uncertain acknowledgement. M4, independent
operator review, deployment capacity qualification and business-pilot entry
remain open.

Next prepare a disk-budgeted restore/replay of the current HTTPS/identity
deployment on a stable execution path. Preserve the current authorization and
phone-MFA state, bound any temporary storage, and reproduce its original
workload before deciding whether a core fix is required. The one-vCPU
VirtualBox reference remains the functional/recovery observation environment;
its stalled multicore path is not reused for capacity claims.

The subsequent HTTPS/identity replica preparation passes restore and protocol
checks. [Prepared subject and accounting prerequisite](M4-WSL2-HTTPS-PREPARATION.md)
retains the cold event-store starting-state difference and open capacity gate.
