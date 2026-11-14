# Exact package-pair recovery and endurance follow-up

14 November 2026. The previous/new package rehearsal passes; the extended
endurance attempt fails. M4 remains open. No production runtime change is
made by this qualification work.

## Upgrade, rollback and interrupted-write recovery

The existing functional recovery harness runs on the owned Ubuntu 24.04
amd64 VM with one CPU and four GiB RAM. The previous package is
`d8414dc620a25eb5336c119a2b3a73cd96dc51be5629f7230c23c816cdecde64`;
the current candidate is
`321ef2cb18811b6f5c85d412c12fa68ad1f5f9061701b2b1b92187bcfd8446d0`.
The actual packaged server binaries are distinct and independently bound to
the recorded package inputs. The current server digest is
`40f6fa8774c13f6bf35e6408ec7d13a2df30d3b7a8bdae173f793ec3d94ea73f`.

Private evidence: `m2-operational-b8619ee3`, independently checked by
`m4-package-pair-20261114/verify-combined.py`. This is one combined functional
run containing the full interruption and replacement profiles, not two
independent runs or a second host.

- Previous/current/rollback viewer logins pass, with actual executable hashes.
- The backup-based rollback restores policy revision 2 after revision 7 was
  activated. The newer timeline is checkpointed before the recovery-point switch.
- Three actual VM power interruptions occur while a journaled request is
  active. Host-fsynced acknowledgement oracles survive. Recovery takes
  39.63, 43.53 and 48.64 seconds; respectively 6/9/12 security events and
  87/100/113 audit records verify.
- Replacement-directory recovery verifies twelve events, 122 audit records,
  six service definitions and the expected token, TLS and authentication assets
  with their recorded permissions.
- Five passkey/TOTP/scoped-token/application-assignment proofs pass across the
  current candidate's recovery stages. Baseline credentials work after rollback.
- The VM stops cleanly. No capacity, fresh-host or physical-storage power-cut
  qualification is claimed from this functional rehearsal.

## Extended endurance failure

The new package then runs the unchanged four-CPU/four-GiB WSL service-slice
profile: a 60-second baseline, 900 seconds each of ERP/storefront/joint abuse,
then a planned 1,800-second shared-source phase. The existing shared-NAT limits
remain 24 MiB client buffer, 192 KiB/s body rate, 5,120 KiB body burst and upload
reservations. Seven prior file manifests are carried forward.

Private evidence: `m4-business-abuse-7f6be464`. Baseline, ERP and storefront
phases pass their native browser, integrity, responsiveness and resource gates.
The joint browser workload completes all sixty waves successfully in
893.24 seconds, but final drain detects two ingest acknowledgement timeouts.
The maximum commit is 7,735.001 ms against the unchanged five-second budget.
The shared-source phase does not execute. This is a retained FAILED sequence.

Independent closed-capture checking verifies SQLite integrity and identical
sender/receiver payloads and sequences; all 41,518 captured requests and 12,200
security occurrences reconcile across 3,364 records. All six sender totals and
collector totals match. No dropped or failed writes are recorded; the export
outbox is empty. Fifty-five export failures recover. Native file verification
checks 376 files totaling 269,516,800 bytes. Configuration is restored and the
owned WSL lab stops cleanly.

The captured joint window averages 49.01% allocation CPU and peaks at 2.26 GB
memory. The sampler has no gap over 1.004 seconds, its longest collection is
15.76 ms, and full memory-pressure avg10 remains zero. Full I/O-pressure avg10
reaches 36.86%. This supports storage-wait investigation rather than a frozen
VM or sustained CPU/memory exhaustion. It does not identify an individual
blocking syscall: this failed run has no sync tracer or per-transaction stage
trace. Captured-window resource analysis is not a substitute for the aborted
phase's complete qualification checks.

The per-connection safety fix remains valid, but it has not eliminated long
commit tails. The candidate is not promoted. The earlier failed captures stay
retained; no evidence is relabeled as a pass.

Next: evaluate a bounded, crash-safe commit/journal alternative in a targeted
experiment, preserving acknowledged-commit durability, file bounds and the
five-second deadline. Validate an actual correction in a focused joint screen
before paying for another full endurance attempt. Deployment qualification,
independent review and the reviewed thirty-day business pilot remain open.
