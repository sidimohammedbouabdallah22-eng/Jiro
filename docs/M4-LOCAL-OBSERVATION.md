# Persistent local reference observation

16 November 2026.

The existing fresh-recovery Ubuntu VM now hosts the restored Dolibarr and
PrestaShop applications behind exact core package `29a27ddc...`, server
`20641e4d...`. The allocation is one vCPU and four GiB for low-rate functional
observation. Capacity qualification uses the separately recorded four-vCPU
profile.

## Installed operation

- The 17 November identity recovery adds a real Keycloak provider, a restored
  database and TLS/client assets, and monitored discovery. The preceding
  HTTPS/MFA window is preserved, including its 33,424.8-second sample gap.
  [Identity recovery and current scope](M4-REFERENCE-IDENTITY-RECOVERY.md).
- One-minute Linux systemd timers collect evidence, deliver durable Telegram
  alerts, and independently supervise the primary alert worker.
- Stable canaries traverse Jiro using locally trusted TLS and perform a read-only
  database query in each application.
- A dedicated monitoring credential has only `monitoring:read` and expires after
  sixty days. Local administrator recovery material is restricted to root.
- Management HTTPS, required local administrator MFA and restored-state recovery
  pass the [management qualification](M4-MANAGEMENT-RECOVERY.md). The private-CA
  and automated-factor scope is recorded there.
- The Windows scheduled task `Jiro Local Reference Monitor` runs independently
  of the chat. It starts the exact owned VM at user logon after Windows restarts.
  Saved state is resumed through a clean guest shutdown and cold start following
  the [storage and recovery review](M4-LOCAL-STORAGE-RECOVERY.md).
- A successful heartbeat requires fresh healthy collection, both watchdogs,
  empty delivery queues and at least five GiB free on the Windows drive.
- Healthchecks.io expects one-minute heartbeats with four minutes of grace.
  Telegram is selected as the external notification route.

## Evidence and limits

The local evidence database is capped at 512 MiB and each delivery outbox at
32 MiB. The host overwrites a single status file each minute. Heartbeats have
an empty request body. The external service receives timing and connection
metadata.

Windows and Linux monitoring suites pass 51 tests each. Business tooling passes
31 tests and identity/host tooling passes 17 tests on each platform. The Windows
host runner passes 17 regression tests, including saved-state recovery, clean
shutdown, retry-marker preservation, disk limits and heartbeat gating.

Actual stopped-application failure and recovery and a primary watchdog outage
longer than 180 seconds produce four Telegram-acknowledged transitions. The
local artifact stores deployment configuration, source hashes, drill results,
reboot verification and external outage/recovery evidence.

The Linux guest reboot changes its boot ID and automatically restores both
applications, relays, gateway, collector and monitoring. Fresh healthy evidence
and watchdog polls return in 73.7 seconds. Restarting the Windows task also
restores successful heartbeats. A controlled gap exceeding five minutes makes
the external check DOWN, and resumed pings restore UP. The maintainer confirms
receipt of all four local transitions and both external transitions.

Private operational material is under
`artifacts/persistent-monitoring-20261116` and the existing restricted Telegram
directory. Keep these artifacts private. The owned VM has an ongoing observation
role and must be stopped and its evidence preserved before qualification reuse.

## Remaining M4 entry work

The recorded window has mode `lab_observation`. Business pilot entry requires
review of the actual operating profile, human factor custody, identity-provider
recovery, independent security review and the remaining entry evidence. Thirty
reviewed business-pilot days remain open. A Windows reboot requires user logon
to launch the scheduled task, and physical whole-PC power/network outage testing
needs a separate maintenance window.
