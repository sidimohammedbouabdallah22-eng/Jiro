# Scheduling and acknowledgement diagnostics

20 November 2026. Core executable and policy remain unchanged. Capacity and the
original uncertain event acknowledgement remain unqualified.

## Qualification changes

Resource recording now runs in a separate Linux process, outside the Python
traffic generator's interpreter lock. Its bounded JSONL output records CPU,
available memory, pressure-stall counters, gateway/collector cgroup CPU counters,
generator scheduling counters and monotonic/raw timestamps. It never invents
catch-up samples after a scheduling pause.

The generator retains eight running worker slots, divided into four navigation,
two upload and two adverse-traffic workers. Scheduled latency still includes
queue delay. Offered rates, 700-KiB attachment fixtures, CPU quota, GOMAXPROCS,
two-second navigation and ten-second upload budgets are unchanged.

Optional tracing attaches only to the owned gateway and collector and records
fsync/fdatasync metadata. It captures no read/write buffers or request bodies.
Trace files have a bounded native job lifetime and file-size limit. Attached
tracing can perturb execution; the optimized syscall filtering option cannot
be applied to an already attached process. Treat traced timings as diagnostic,
not capacity approval. See the
[strace manual](https://man7.org/linux/man-pages/man1/strace.1.html).

## Traced diagnostic

The baseline passes at 141.3 ms scheduled navigation p95 and 3,163.6 ms upload
workflow p95. The separate-source phase then reaches the bounded legitimate
backlog limit and the run stops. Four checksum uploads verify and are deleted.
All 12 security-event occurrences reconcile with identical receiver contents.

The independent recorder retains 81 samples and passes the coverage rule for
this partial capture; its largest gap is 3.889 seconds. This does not establish
coverage for a complete five-minute profile. CPU throttling is observed:
gateway throttled time increases by about 29.7 seconds. That aggregate counter
is not a direct measure of wall-clock outage or proof of the earlier cause.

Ninety-six observed disk-sync calls have a maximum duration of 15.651 ms and
p95 of 6.272 ms. The maximum group-commit metric is 85.916 ms. Ingestion
timeouts, queue drops and write failures are zero. One export failure precedes
successful drain. The earlier timeout did not recur in this shorter run, so
these observations cannot explain or close that historical failure.

## Untraced control and platform disposition

The control keeps the same workload, sampler, pools and quota while disabling
ptrace logging. It does not reach load generation: the four-vCPU Ubuntu guest
reports an RCU scheduling stall and missed timer wakeups during warmup. The
serial log identifies CPU 1 and four online CPUs. The VirtualBox log confirms
NEM fallback on this Windows host. This is a failed control, not a valid
comparison of traced and untraced application performance.

The sampled Windows observer records a maximum aggregate CPU utilization of
61% and at least 12.45 GiB free physical memory. These low-frequency samples
cannot rule out every host scheduling disturbance. No universal VirtualBox
or NEM defect is claimed.

One owned NAT reattachment is recorded before load. The qualification parent
and its restoration guard are cancelled after preserving diagnostics. The
guest subsequently reaches its poweroff target, but the hypervisor remains
running; an explicit hypervisor stop is recorded after that guest shutdown.
The VM is cold-started with its original one-vCPU allocation.

The recovered checkpoint confirms current-boot samples and watchdog polls,
healthy services, three monitoring database integrity checks and unchanged
core/policy hashes. Temporary CPU controls are removed by the cold start.
No further multicore capacity claim should use this particular execution path
without a successful platform requalification.

## Fixed stale-boot health

The investigation identifies an independent monitoring error. A previous boot's
recent sample or watchdog poll could satisfy the 180-second freshness limit,
briefly reporting recovery before current-boot observations arrived.

The public helper scripts/reference_guest_status.py now compares sample and
watchdog timestamps with the current Linux boot epoch as well as the freshness
window. Four tests cover prior-boot samples, prior-boot polls, current data and
future timestamps. The helper is atomically installed on the reference without
restarting services or changing the WAF policy. Cached observations cannot
announce recovery. The prior encrypted recovery kit predates this helper fix;
its next supplement must include the updated helper and deployment hash before
that kit can claim the current operator-tooling version.

Restricted proofs are under artifacts/m4-scheduling-ack-20261120, including
the trace, source hashes, cancelled-control diagnostics, guest shutdown proof,
host observer and recovered checkpoint. Operator-review drafts retain these
failures and remain unable to authorize a business pilot.

Next prepare a disk-budgeted replay in the existing isolated WSL2 capacity lab.
Keep this one-vCPU VirtualBox VM for functional/recovery observation. WSL2
results must retain their distinct platform scope, and the original uncertain
acknowledgement still needs stable-host reproduction and resolution.

The planned WSL2 bounded replay subsequently passes all five browser/abuse
phases with exact event delivery and no ingest timeouts. This narrows the
observed failure scope without proving a root cause for the earlier deployment.
[Measured results and next endurance sequence](M4-WSL2-REPLAY.md).
