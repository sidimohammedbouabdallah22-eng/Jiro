# M4 allocation accounting — 24 November 2026

25 November update: the original HTTPS screen now passes with this accounting.
See [the integrated capture and remaining contention gate](M4-HTTPS-ALLOCATION-SCREEN.md).
The sections below preserve the 24 November qualification scope.

The reference recorder now has an explicit cgroup-v2 mode. Host-wide CPU and
MemAvailable remain diagnostic fields; they must not establish spare capacity
for a smaller workload allocation. Existing historical profile acceptance and
its executable pins are unchanged. The new mode is not yet wired into the
original HTTPS screen's acceptance checker.

The recorder retains raw controller files, hierarchy identities, process start
times and memberships. CPU consumption is normalized by the smallest finite
ancestor quota or effective CPU-set intersection, including fractional quotas.
This is a shared quota ceiling, not a CPU reservation. Memory headroom is the
minimum of host availability and each finite ancestor's limit minus its current
usage; this includes memory charged to siblings. Leaf and finite-parent memory
events and CPU throttling counters remain visible. Percentages are not clamped:
quota-period boundary effects can produce short intervals above 100 percent.

Counter resets, changed controllers/cgroup identities, changed process identities
or membership, missing data and namespace-relative cgroup mounts invalidate
evidence. An invalid sample resets the interval baseline. Consumers must reject
invalid/missing intervals and insufficient coverage, rather than average them
away. A membership manifest must enumerate the complete workload, including the
generator; the recorder adds its own PID. Checking supplied members does not
prove that the caller supplied every component.

## Qualification

Windows tests cover tighter fractional parents, CPU-set intersection, sibling
memory pressure, over-limit headroom, ancestor OOM counters, process-name parsing,
PID reuse, path-prefix escapes, controller changes and counter/clock resets.
The 10 new tests and 80 existing `test_reference_*.py` tests pass.

The owned WSL2 replica passes native tests and bounded real-controller probes:

- A common four-CPU, 4 GiB slice, despite WSL exposing 12 CPUs and about 11 GiB.
- A nested half-CPU, 128 MiB service, including observed CPU throttling.
- Live generator/sampler membership, outside-process rejection, and independent
  recomputation of every recorded interval from retained raw samples.

These short probes are accounting qualification, not throughput, latency, attack,
business-workflow or endurance qualification. No gateway binary, credentials or
policy changed. Transient workers and the owned WSL distro are stopped afterward.
Restricted evidence is under `artifacts/m4-cgroup-20261124`.

## Reference storage recovery

The separate reference VM became unreachable during this work. Preserved guest
logs show repeated ATA DATA SET MANAGEMENT timeouts and a blocked kernel worker;
VirtualBox logs show pending DISCARD requests. ACPI shutdown did not complete,
and VirtualBox poweroff then stalled waiting for the AHCI asynchronous task.
After preserving diagnostics, the exact VM process was identified through its
UUID-bound log and terminated. No disk image or recovery set was deleted.

The same disk attachment was changed from discard on to off while the VM was
stopped, then cold-started. HTTPS, both application canaries, provider discovery,
scoped SSO, administrator MFA enforcement, revoked-token rejection and fresh
monitoring pass afterward. The running executable and policy retain their
previous qualified SHA-256 values. No human phone-factor sign-in was performed.
This is an unclean VM recovery, not proof of zero data loss or complete database
integrity. The precise host-side cause of the discard stall remains unproven.

New VirtualBox fixtures now default to discard off, record that choice, and expose
an explicit `--enable-discard` opt-in for separately qualified hosts. No new VM
was created to test this argument; help/parsing and compilation were checked.
Disabling discard means online TRIM will not reclaim image blocks automatically;
existing low-space monitoring remains necessary. Existing latency/storage results
are not transferred to this changed attachment profile. See the
[VirtualBox storage-attachment reference](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/vboxmanage.html).

Docker runtime inspection shows that the existing daemon default already places
the restored containers in `jiro-m4.slice`. An empty per-container CgroupParent
does not establish that a container escaped the allocation. Inventory still
shows some relay units using system.slice; their actual running PIDs and complete
workload membership must be qualified before a capacity claim.

## Remaining gate

Adapt the original HTTPS screen and independent checker to the explicit new
allocation mode, pin the current executable/policy, verify placement of every
application, identity, relay, collector, generator and sampler process, then
replay the unchanged business/abuse sequence with exact event accounting. Add
repeated full history scans as CPU competition. Retain latency, cleanup, delivery,
coverage and headroom gates. Earlier host-wide capacity evidence is not promoted.

Controller semantics follow the [Linux cgroup-v2 documentation](https://docs.kernel.org/admin-guide/cgroup-v2.html).
M4 remains open; no business pilot starts from these results.
