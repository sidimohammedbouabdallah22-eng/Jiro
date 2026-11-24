# History verification contention qualification

24 November 2026. C3 mutation-lock/retention work is qualified and deployed to the
owned reference. M4 remains open; raw full-chain CPU cost is still a capacity concern.

## Measurement and change

The baseline at d7504d8 decoded/retained the complete policy chain while holding
the policy/identity mutation mutex. A synthetic Windows workload of 1,000 revisions
with 32 KiB of valid policy comments took approximately 0.54 seconds and allocated
415 MB per history request. A deterministic regression also showed history and
snapshot reads waiting behind that mutex.

The correction streams verified snapshots and retains only metadata or the selected
policy, pins reads to the runtime captured at request start, and removes verification
from the mutation critical section. Rollback rechecks that exact runtime after its
scan, so concurrent policy changes are not overwritten. One full-history scan is
allowed per gateway; competing scans return retryable conflict. Every ancestor is
still read and validated, including ancestors older than a selected snapshot.
Bounded regular-file reads reject oversized/replaced files and symlinks. The root
checksum is tied to the captured live configuration. Strict JSON decoding uses
byte readers to avoid intermediate strings; unknown-field/single-object rules
remain unchanged. [API and integrity contract](HISTORY-VERIFICATION.md).

## Controlled Linux benchmark

The baseline executable was built from detached d7504d8 plus the identical benchmark
fixture. Candidate and baseline ran sequentially in the owned WSL2 lab with
GOMAXPROCS=3, three iterations per run and three runs, against warm-cache synthetic
single-application histories. Setup excludes Coraza compilation and fsync cost.
GNU time captures peak RSS for each entire benchmark process. These are synthetic
verification measurements, not production WAF memory/capacity claims.

| Measure | Baseline | Candidate |
| --- | ---: | ---: |
| History, median per operation | 475.6 ms | 533.1 ms |
| Selected snapshot, median per operation | 472.8 ms | 528.8 ms |
| Allocated bytes per history operation | 414.7 MB | 337.2 MB |
| Peak RSS of benchmark process | 87.2 MiB | 23.8 MiB |

Allocation falls about 19% and benchmark peak RSS about 73%. Full scans are roughly
12% slower on Linux; Windows also shows a modest latency regression. This is an
explicit memory/lock-contention trade-off, not a scan-speed improvement. Repeated
large history scans must be included in CPU/headroom qualification. No blind cache
or skipped-ancestor optimization is used to improve a headline result.

## Correctness and deployment

The before-fix contention test fails; the corrected regression passes. Controlled
interleavings pause an ancestor read while a real policy update completes, verify
that a read remains pinned, and reject a rollback whose captured runtime became
stale. Competing history/snapshot scans are refused. Concurrent publication
uncertainty is not hidden. Tests reject missing/corrupt ancestors, bad parent
ordering, oversized/symlink files and a self-consistently rewritten active snapshot
that differs from the serving runtime. The real HTTP conflict/uncertainty mapping
is checked. The full Windows Go suite passes. Native Linux results include 59
passing affected gateway tests/subtests and the audit/recovery suites; selected
legacy/helper fixtures remain explicitly skipped where their prerequisites are absent.

The isolated business replica passes resource-aware upgrade, coordinated checkpoint
verification, candidate/baseline/rollback HTTPS, scoped SSO, MFA policy, revoked-token
and both business canary checks. Existing publication-failure, archive-capacity and
recovery procedures remain covered. The replica is restored to its original
configuration and stopped. The temporary baseline worktree is removed; its commit,
fixture hash and executable hash are retained.

The reference deployment takes a current cold coordinated checkpoint and qualifies
its actual limits before switching the gateway executable. The running hash matches
the candidate. Policy/account bytes are unchanged, event export drains, and HTTPS,
identity, canary and direct history/snapshot API checks pass. A fresh sample and
external heartbeat are healthy. Prior executable/override and current checkpoint
remain available for binary rollback; credentials are not automatically restored.

Package SHA-256:
`54dc0415e8aa00e977ad282ba0ec948e7aea8667c1e1b3dcf2217dfb11b54db8`.
Running server SHA-256:
`8bf337d31fe5006707b0eb3c3dbf56912e25c1c324fc3276ae21493f451829df`.
Previous server SHA-256:
`785640c00e3f579f0f4698ce4a941c214028bcff12ba92a887f620800edf5879`.
Policy revision 2 remains:
`350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94`.

Restricted evidence is under `artifacts/m4-history-20261124`, including before/after
benchmarks, allocation profile, contention regression, deterministic interleavings,
native logs, source bindings and deployment/monitor reports. Builds use reviewed
working-tree inputs bound by hashes to the recorded source commit. No new phone
factor sign-in, physical-power-loss, race-detector or long-endurance qualification
is claimed. Prior capacity evidence is not promoted to this build.

Next implement cgroup-aware accounting and replay the original HTTPS capacity
profile, adding repeated full history scans to the competing CPU workload. C3's
critical-section and retained-body issue is addressed; its raw verification cost
remains an explicit workload concern. Independent review, storage and continuous
business-pilot gates still keep M4 open.
