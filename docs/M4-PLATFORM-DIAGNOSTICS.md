# Bounded qualification-runner diagnostics

## Findings and limits, 12 November 2026

The retained browser kernel panic and multi-vCPU boot failures remain unresolved.
Current VirtualBox 7.2.22 logs report AMD-V unavailable, Windows Hypervisor
Platform imports and active NEM fallback execution. The Linux guest is Ubuntu
24.04 amd64 with kernel 6.8.0-147-generic. Oracle documents conflicts between
VirtualBox and Hyper-V on the same Windows host. This identifies a relevant
backend condition; it does not establish the unique cause of the kernel panic.
The guest's KVM paravirtualization interface is separate from that host backend.
[Oracle troubleshooting](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/Troubleshooting.html),
[guest paravirtualization interfaces](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/working-with-vms.html).

Earlier retained CPU-only probes also failed with Jiro stopped. This increment
uses bounded probes and improves failure handling instead of repeating open-ended
kernel/interface experiments. Windows hypervisor/security settings and Linux
boot parameters are unchanged. Selected-host stability, capacity and pilot entry
remain mandatory gates. No diagnostic below certifies platform stability.

## Controlled probes

`m4-platform-probe-e9c4286f` completes a one-vCPU/four-GiB diagnostic with Jiro
stopped and no running application containers: 15 seconds of CPU hashing and ten
headless Chromium launches. Browser pages are local-only, and the recorded page
network-attempt count is zero. No panic reproduces in this short screen.

That run then deliberately directs the shutdown SSH client at a reserved,
unreachable loopback port. The guard powers off the validated owned VM and
verifies/restores its original one-vCPU configuration. Total elapsed host time
is 70.08 seconds. This tests cleanup after SSH loss; the forced shutdown is not
a passing WAF qualification.

`m4-platform-probe-06c6261a` repeats the two-vCPU boot screen. It fails its
120-second SSH deadline, with the serial log still at early driver loading.
No qualification workload starts. Logs are captured, the owned VM is powered
off, and its original CPU setting is verified. Total elapsed time is 135.80
seconds. This is a retained failed diagnostic, not evidence that the boot
problem is fixed.

The independent diagnostic checker validates frozen sources, actual VBox CPU
configuration, serial/cleanup records and completed guest-probe output. Both
captures verify and each rejects five false promotion/cleanup claims. The
reports explicitly set qualification_performed and platform_stability_qualified
to false.

## Runner changes and normal-path verification

The deployment-recovery runner now shares a per-VM lease with the new diagnostic
runner. It verifies the registered VM's configuration path and UUID against the
owned artifact directory. For a powered-off guest, it preserves the previous
serial log before arming a fresh one, preventing stale panic evidence from
being attributed to a new boot.

SSH startup has a 180-second deadline. While SSH/SCP commands run, the host
checks serial output for a kernel panic, including markers split across reads.
On panic or command timeout it kills/reaps only the subprocess it started and
preserves partial output. Cleanup attempts graceful shutdown, then uses bounded
VirtualBox poweroff only for the validated owned VM if SSH is unavailable or the
guest remains running. The result and private diagnostics survive cleanup errors.
A forced shutdown, panic or missing cleanup evidence cannot qualify as a pass.

The new normal-path run `m4-deployment-recovery-05b13e6b` passes the complete
four-phase browser/TLS/identity recovery sequence with graceful shutdown. The
independent checker verifies four security events, 107 administration records,
CA/provider/database/factor restoration and fourteen invalid-claim rejections.
It checks the guard's host cleanup/serial/hardware records too. This remains a
functional reference pass on one vCPU/four GiB, not a resolution of the retained
platform failures. [Browser procedure](M4-BROWSER-IDENTITY.md).

Ninety-four focused Python tests pass. New cases exercise fragmented panic
detection, child-process reaping, bounded deadlines, previous-log preservation,
lease exclusion, rejection of outside ownership paths/running diagnostic targets,
failed-SSH fallback and rejection of hidden/forced cleanup claims.

## Reproduction and privacy

Use only an idle, explicitly owned disposable qualification VM. The diagnostic
entrypoint refuses a running guest and optimized Python. CPU-profile experiments
restore the original CPU count after shutdown. It never changes host hypervisor
features or kernel boot configuration. A CPU/browser probe stops the owned
openwaf.service and requires no waf-server process and no running Docker
containers before starting. It does not stop arbitrary containers to satisfy
that precondition.

```powershell
python scripts/diagnose-owned-vm.py --vm <owned-vm> --disposable-vm --cpu-seconds 15 --browser-launches 10 --exercise-failed-shutdown
python scripts/diagnose-owned-vm.py --vm <owned-vm> --disposable-vm --cpus 2 --boot-only --boot-seconds 120
python scripts/check-platform-probe-evidence.py <probe/result.json>
python -m unittest discover -s scripts -p test_owned_vm_watch.py
```

Guest/VBox/serial logs and machine metadata stay in restricted private artifact
directories. Existing evidence is retained. The guard applies to the deployment
recovery and diagnostic runners; other lab runners still need their existing
idle-lab discipline and cleanup procedures.

Deployment-readiness preflight is now implemented and correctly blocks this
lab from business pilot entry. Next: collect selected-host stability/capacity,
DNS/TLS trust, administrator recovery, actual recipient delivery and off-host
supervision evidence, then independent review and the reviewed pilot. Unresolved
host limitations remain visible. [Entry gate](DEPLOYMENT-PREFLIGHT.md). [Roadmap](../ROADMAP.md).
