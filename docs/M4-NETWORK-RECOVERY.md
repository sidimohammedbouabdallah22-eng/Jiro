# Reference network recovery

The original 19 November virtual-uplink run failed its recovery deadline and
required intervention. Preserve that evidence in `m4-host-recovery-20261119`.
Its VirtualBox log includes a long guest heartbeat gap and a NAT wakeup socket
error. Those observations do not prove a root cause in Jiro or VirtualBox.

The new screen records failed samples as they happen, the restoration command's
start/end times and the latest recovery status, including failed runs. Passing
requires a fresh successful external heartbeat, a sample and both watchdog polls
after reconnection, and the same guest boot. A successful cable command alone or
a reboot cannot satisfy the gate. The independent restoration process continues
without Codex. Four tests cover restoration guards and incomplete/stale recovery.

A bounded recorder inside the guest observes carrier, interface addresses,
default route, SSH service state and monotonic time every five seconds. It uses
temporary `/run` files and a transient systemd unit. Captured data stays in local
restricted artifacts, without credentials or packet bodies. This distinguishes
an active guest with a disconnected uplink from a stalled guest. It is diagnostic
instrumentation rather than a change to the WAF's request path.

The upstream NAT source contains the matching wakeup-socket message. Windows
error 10040 denotes a message/buffer size error. This is a diagnostic lead, not
a confirmed explanation of the original outage. See the
[Oracle source](https://github.com/VirtualBox/virtualbox/blob/main/src/VBox/Devices/Network/DrvNAT.cpp)
and [Microsoft error definitions](https://learn.microsoft.com/en-us/windows/win32/winsock/windows-sockets-error-codes-2).
No hypervisor binary or Windows network setting was changed for the repeat runs.

## Instrumented repeats

Two 120-second virtual-cable outages pass without manual intervention or a
guest reboot. Full-cycle durations are 184.1 and 228.2 seconds; fresh healthy
heartbeat observations follow restoration by 58.0 and 105.3 seconds. The guest
recorder contains 89 records, one boot ID and a maximum interval of 5.041 seconds.
SSH remains active inside the guest and carrier returns from zero to one. The
recorder and transient unit were stopped and their temporary guest files removed
after readback. Run hashes and restricted evidence are under
`artifacts/m4-network-recovery-20261119`. These passes do not explain or erase the
original failure.

## Operator-triggered physical-network screen

`scripts/qualify-reference-physical-network.py` passively records an explicitly
selected physical adapter by GUID. It cannot disconnect or reconnect networking.
Arm it only after a fresh healthy baseline and a read-only recovery checkpoint.
The native worker has a 45-minute deadline and writes bounded local evidence.

The operator unplugs the Ethernet cable, keeps Wi-Fi disconnected and the PC
awake for six minutes, then reconnects Ethernet. The screen requires at least
three distinct failed-heartbeat observations over three continuous minutes with
the selected adapter disconnected, while local application samples remain good.
Recovery requires the adapter up, fresh successful heartbeat and watchdog polls,
unchanged guest boot/executable/policy, nondecreasing evidence count, database
integrity and empty outboxes. External HealthchecksBot DOWN/UP receipt remains
a separate human confirmation. Three tests cover the physical adapter identity,
outage distinction and recovery freshness.

After recovery, inspect `result.json` and confirm the external messages before
closing the physical-network gate. A silent or unperformed drill never passes.
The original intermittent virtual-network failure still needs disposition in
the deployment review. The 30-day business pilot remains unstarted.

## Physical Ethernet result

The recorded adapter transitions are 20:19:36 disconnected and 20:30:00
reconnected on 19 November, local UTC+1 time. The sampled link-down interval is
approximately 624.6 seconds. Ten distinct heartbeat failures span 569.8 seconds
of qualified local-service/adapter-down evidence. Application samples and local
watchdogs continue, and the guest boot is unchanged. The after-recovery status
at 20:31:12 has successful heartbeat delivery; the complete checkpoint finishes
at 20:31:30. All three databases pass integrity checks, both alert outboxes are
empty, executable/policy hashes match and sample counts advance. Twelve
cross-checks against the armed baseline pass. The native worker exits normally.

Restricted evidence and hashes are in
`artifacts/m4-network-recovery-20261119/physical-ethernet/review.json`. External
HealthchecksBot DOWN/UP receipt is explicitly confirmed by the maintainer. The
physical Ethernet recovery and external alert-delivery gate passes on this
reference. The immutable automated result retains its original pending receipt
field; the separate external receipt and review record complete that evidence.
This pass covers Ethernet loss with the PC and local VM running. The intermittent
virtual-uplink failure and business pilot entry remain open.

## Controlled NAT backend reattachment

A separate 19 November run detaches the owned NAT backend for 120 seconds, then
an independent native process reattaches it and verifies the original localhost
SSH forwarding rule and cable state. The complete qualification passes in
250.4 seconds, with the same guest boot, fresh local samples and watchdog polls,
and a successful normal-monitor heartbeat. One heartbeat transport attempt
fails during recovery; a later normal monitor cycle succeeds. The original
intermittent failure is not reproduced by this test.

Run the controlled mechanism screen from a healthy reference with
`scripts/qualify-reference-network.py --fault nat-backend --output <new-artifact-directory>`.
The guard refuses an unexpected VM UUID, adapter mode or forwarding rule. While
the adapter is detached, VirtualBox omits inactive forwarding details; the guard
checks the exact rule again after reattachment. Eight network-tool tests pass,
including a regression that prevents publishing a pass before final cleanup
and safety-process completion succeed.
Evidence is in `artifacts/m4-network-recovery-20261119/nat-reattach-1`.

This qualifies the reattachment mechanism under a controlled detach. It does not
prove that it fixes the retained intermittent failure, and it is not an automatic
repair policy. No automatic adapter reset or VM reboot was added to the monitor.
The failed reconnect command in the original run was accepted without a matching
NAT link-up log until manual backend reattachment. The wakeup socket warning is
also present in successful runs, so it cannot alone identify the fault.

The original issue remains unaccepted for business pilot entry. Continue using
this intermittent desktop as a bounded lab; a selected production/pilot host
must resolve or avoid the host failure and meet its availability requirements.
The next engineering work can proceed against the selected workload/resource
profile while this host constraint remains visible.
