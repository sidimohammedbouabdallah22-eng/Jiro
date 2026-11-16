# Local storage and recovery review

16 November 2026. The ongoing reference observation uses the existing Ubuntu
VM, one vCPU and four GiB, with exact core package `29a27ddc...` and server
`20641e4d...`. The policy remains revision 2. Business-pilot entry is pending.

## Corrected operating gaps

The Windows logon task originally handled only a powered-off VM. A later
Windows boot left the VM in its saved state and the task withheld heartbeats.
The runner now recognizes saved state, verifies the owned VM UUID, and keeps
startup recovery status in a bounded local file.

Qualification also exposed a repeatable firmware failure on a guest reboot
after saved-state resume. Linux completed shutdown and the VM entered network
boot. The same sequence failed with disk-first boot selected. Cold-started
guest reboot qualification passed in 73.8 seconds. Both firmware failures and
the shutdown hang are retained. Recovering the second hung VM required ending
its verified owned process after Linux had completed shutdown.

The local startup workaround resumes saved state, requests a clean guest
shutdown over strict-host-key SSH, then cold-starts the VM. A persistent retry
marker records incomplete recovery. The routine startup path uses bounded
waits and preserves the marker on failure. Physical Windows reboot qualification
and the underlying VirtualBox defect remain open.

The scheduled-task saved-state workaround passes a real resume, graceful
shutdown and cold start. Independent rechecking requires a healthy sample and
both watchdog polls collected after startup, with successful outbound heartbeat
delivery. A preliminary capture that used a still-fresh pre-startup sample has
been superseded by that stricter verification. A subsequent guest reboot passes
in 73.9 seconds with another changed boot ID and fresh monitoring evidence.

## Storage and sandbox settings

All four business containers now use Docker JSON logs with `max-size=10m`
and `max-file=3`. The migration reuses the existing images and data volumes.
Previous stopped containers remain available for rollback. The first attempt
rolled back because the readiness check ran before the gateway listener was
ready. The repeated migration waits for actual sampler success and passes.
Both application/database canaries pass afterward.

Future business and fresh-recovery fixtures explicitly set the same Docker
log options. The owned reference guest also has a 128-MiB persistent journal
budget, a 32-MiB runtime journal budget and two GiB of journal free-space reserve.
Docker and journal rotation cover their respective logs. Application data,
database growth and other Windows activity require separate observation.

During a 24.6-minute interrupted reference interval, the evidence database grows
by eight KiB. Event, collector and alert database sizes stay constant. The
retained observation contains real availability gaps, including the saved-state
outage and firmware recovery tests. This interval provides a short storage
measurement. Longer uninterrupted storage and workload qualification remain open.

The reference gateway and collector now use the packaged privilege and
filesystem restrictions. Live observations pass all nine checks, including
empty capabilities, restricted home/device access, finite memory/task/file
limits and exact running binary/policy identity. The read-only observation
helper accepts the explicit owned business-gateway unit family while preserving
its default packaged-service behavior.

Core event databases retain their exclusive live owner. Storage inventory
records their filesystem sizes and reports unavailable SQL metadata when the
owner holds its lock. Monitoring databases and pending queues remain readable
through their normal access rules.

## Entry review

The deployed proxy accepts the two trusted application names and rejects an
untrusted certificate chain and a wrong hostname. The entry snapshot at this
stage recorded loopback HTTP management, disabled administrator MFA enforcement
and no selected identity provider. The later [management qualification](M4-MANAGEMENT-RECOVERY.md)
configures HTTPS and enforced MFA, verifies factor recovery and credential
rotation, and restores these assets into new active paths. Provider recovery
remains pending.

The next engineering part is identity-provider recovery on this same application deployment.
Selected-profile capacity/storage review, independent security review and
thirty reviewed business-pilot days remain open.

Private logs, source snapshots, test results, inventory and recovery captures
are under `artifacts/persistent-monitoring-20261116`. Keep this directory private.

Focused verification passes 116 tests on Windows and 99 on native Linux. The
Windows-specific host runner accounts for the additional 17 tests.

Docker requires container recreation to change an existing container's logging
configuration. [Docker logging configuration](https://docs.docker.com/engine/logging/configure/).
