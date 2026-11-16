# Pilot fault detection and webhook delivery

16 November 2026, Telegram route enrollment. The watchdog and supervisor now
support direct Telegram delivery through their existing durable outboxes.
A dedicated bot is enrolled in the maintainer's private chat. A harmless setup
notification receives a verified API acknowledgement and human receipt
confirmation, with an empty test outbox. Credentials and recipient identifiers
are retained in restricted local configuration. Windows and native Linux
monitoring suites pass 51 tests each. Telegram retries can repeat an accepted
message after an ambiguous network failure, carrying the same event ID.
Persistent deployment, off-PC availability monitoring and the remaining pilot
entry reviews are pending. [Integration and operating contract](TELEGRAM-ALERTS.md).


## Startup and observation corrections, 16 November 2026

The watchdog compares sample timestamps with the completed evidence read.
Healthy commits that occur after a polling tick begins remain valid. Samples
dated beyond that completed read still produce `sample_time_invalid`.

Initial alert/supervisor state is prepared in a private, mode-0600 temporary
database within the state directory. After schema and identity commit, an
exclusive hardlink publishes the complete database and the temporary name is
removed. Concurrent first polls use the winning complete database. Failed
initialization cleans its temporary file so a later poll can retry. The state
filesystem must support same-filesystem hardlinks. Windows NTFS startup tests
and Linux tmpfs/ext4 qualification pass.

Existing valid outboxes retain their identity and pending deliveries. Preserve
an incomplete state file left by an earlier version for diagnosis, then choose
a fresh state path and update/requalify the supervisor binding as required.

Disk-full tests verify committed samples, pending event identities, exact
receipts and retry behavior. The complete 15-case deployed alert/watchdog
rehearsal also passes with the corrected tools. Real recipient confirmation
and independent-host supervision remain deployment gates.
[Complete qualification](M4-MONITOR-STORAGE.md).


## Independent supervision update, 12 November 2026

The new management-certificate-health candidate passes the 15-case rehearsal and
independent watchdog supervision in `m4-alerts-b4c7d926`. Six secondary firing/
recovery transitions acknowledge through a separate receiver and credential.
This supersedes the earlier local-supervision gap below. Actual recipient
delivery and external host-loss monitoring remain open.
[Exact package, evidence and limits](M4-IDENTITY-OPERATIONS.md).

Deploy `pilot.py`, `pilot_alerts.py` and `pilot_supervisor.py` together. Create
the separate system account `openwaf-supervisor` without interactive login,
and a 0700 `/var/lib/openwaf-pilot-supervisor` owned by that account. Complete
`config/pilot-supervisor.example.json` and install it root-owned, group-readable
by `openwaf-supervisor` at `/etc/openwaf-pilot/supervisor.json`. Permit directory
traversal to its config and own token. Its distinct webhook credential must be
readable only by that account and root. Choose an independently operated
destination, and test an actual recipient's receipt.

Pin `watchdog_config_sha256` to `pilot.digest()` of the parsed primary
`alerts.json` configuration. For example, run beside the installed modules:

```sh
python3 -c 'import json,pilot; print(pilot.digest(json.load(open("/etc/openwaf-pilot/alerts.json"))))'
```

After the primary watchdog creates its database, grant only read/traverse access
to its state directory and read access to the database, for example with POSIX
ACLs. Keep the primary webhook credential inaccessible to the supervisor:

```sh
sudo setfacl -m u:openwaf-supervisor:rx /var/lib/openwaf-pilot-alerts
sudo setfacl -m u:openwaf-supervisor:r /var/lib/openwaf-pilot-alerts/outbox.db
```

Install the shipped `openwaf-pilot-supervisor.service` and `.timer`, reload
systemd and manually run the service before enabling its timer. Verify its UID
can read the target database, cannot write it and cannot read the primary
webhook token. Reapply explicit access after replacing/recreating that database.
The supervisor state path must differ from the primary database. A configuration
change requires a new state path with the previous outbox preserved and drained.
Its one-minute timer reports missing polling or sustained oldest-pending delivery
after 180 seconds, plus unavailable/invalid target state. Monitor the supervisor
and complete host loss from outside the host.

## Current-package deployment rehearsal, 9 November 2026

`artifacts/m4-alerts-23909912/result.json` and `verification.json` pass on
`openwaf-m2-24.04-0de3d6f6`, the separately provisioned Ubuntu 24.04 amd64
target used for the current-package fresh-host restore. Package SHA-256 is
`f7efe1e953fac810f932bb7f59fe373b0fb2b0577b328ecca40b33bd3c097063`,
and server SHA-256 is
`75ee8698e1ef1b5e5bf9e039943d6d2e80e3076354cee343d5dc67a8c38ad3d8`.
The run ends with the VM powered off and preserves private evidence.

All fourteen earlier fault cases pass on this package, followed by timer-driven
sampling, watchdog execution, missing-sample notification with the sampler and
its timer stopped, and a fifteenth healthy recovery case. The shipped timer
intervals remain intact. Only their target service names change to the owned
fixture names. Both timer templates join the frozen measurement sources.
The timer stage starts services through their schedules and waits real wall time.

Fourteen alert transitions receive exact acknowledgements. One retried identity
is deduplicated. Three committed security events and all 33 final administration
records match independent receiver bytes. One intentional disk-full write is
unacknowledged and remains explicitly counted. The checker also verifies the
timer-stage sample counts, missing-sample event ID/timing and subsequent
resolution against captured databases. Ten invalid report mutations reject.

The first attempt, `m4-alerts-3627e2b9`, stopped before fault injection because
the fixture ownership guard only recognized the older operational layout.
The corrected guard accepts both owned layouts and requires the exact three
service names to match their layout and fixture tag. Six regressions cover both
valid layouts, external paths, mismatched tags/namespaces and duplicate services.
Fourteen existing pilot/watchdog tests and ten business-recovery tests also pass.

The receiver is the isolated lab webhook. Real recipient delivery, supervision
of the watchdog itself, actual deployment certificates/provider recovery,
independent review and the reviewed business pilot remain open.

## Watchdog operation

`scripts/pilot_alerts.py` runs independently of pilot sampling. It reads the
manifest-pinned pilot evidence database and durably queues failure/recovery
transitions. It detects failed samples, evidence unavailable to its account,
samples older than 180 seconds, invalid sample timing, watchdog clock reversal
and an evidence-reading backlog. It does not change samples or daily reviews.

The current lab qualification passes. No business pilot or real operator
notification path has been qualified. The webhook receiver in that qualification
is an isolated local test service, not a mail, chat or incident-management system.

## Deploy the watchdog

Complete `config/pilot-alerts.example.json` alongside the reviewed pilot manifest.
Choose a concrete deployment identifier, absolute manifest/evidence/token paths
and an approved webhook endpoint. Store the distinct webhook bearer token in a
0600 file owned by the watchdog account; restrict Windows ACLs when applicable.
The monitoring token stays in the pilot manifest's separate restricted file.

Install `pilot.py` and `pilot_alerts.py` together at `/opt/openwaf-pilot`. The
example `deploy/linux/openwaf-pilot-alerts.service` and `.timer` use the existing
`openwaf-pilot` account, with read-only access to `/var/lib/openwaf-pilot` and a
separate writable 0700 `/var/lib/openwaf-pilot-alerts` directory. Install the
completed config at `/etc/openwaf-pilot/alerts.json`. The service has no dependency
on the sampler or WAF being up. The timer runs independently each minute.

Run the service manually and inspect a healthy result before enabling the timer.
Use absolute deployed paths for a direct invocation:

```sh
python3 /opt/openwaf-pilot/pilot_alerts.py \
  --config /etc/openwaf-pilot/alerts.json \
  --state /var/lib/openwaf-pilot-alerts/outbox.db
```

The state file is created exclusively on first use. Config identity is pinned;
changing the config requires a new state path. Drain/preserve an existing outbox
before replacing it. Token contents can rotate without changing the config.
Exit 0 means no active condition and no pending delivery; 1 means an active
condition or pending delivery; 2 means watchdog configuration/storage failure.
Monitor nonzero service results and missing watchdog executions independently.

## Receiver contract and bounds

The watchdog POSTs JSON to the configured endpoint with a bearer credential.
Remote endpoints require verified HTTPS. HTTP is permitted only on loopback.
Proxy environment variables are ignored; redirects are rejected. Notifications
contain only schema, event ID, deployment identifier, `firing`/`resolved`, a fixed
reason, safe failed-check names and observation time. They exclude probe bodies,
URLs, credentials, cookies, application logs and raw exception messages.

The receiver must durably commit and deduplicate `event_id` **before** replying
HTTP 200 with:

```json
{"accepted": true, "event_id": "the-exact-received-event-id"}
```

An arbitrary successful status or mismatched ID is not acknowledgement. Delivery
is at least once: an uncertain acknowledgement can cause retry of the same ID.
Receivers must tolerate that replay with identical payload bytes. Firing and
resolution use distinct event IDs; group conditions by deployment, reason and
failed-check names. Receiver acknowledgement proves receipt, not human review
or notification delivery by a downstream integration.

SQLite FULL synchronization preserves pending transitions across watchdog
restarts. Each invocation reads at most 256 new samples and attempts at most
eight deliveries with a 20-second batch budget. Each network worker is bounded
to five seconds; response bodies are limited to 4 KiB. A failed delivery stops
the batch and retries at the next invocation. Pending rows are never evicted.
The outbox allows 1,024 pending transitions and a 32-MiB main database, retaining
a bounded recent acknowledged history. Exhaustion is an explicit failure, not
silent pruning. Allow space for SQLite journals as well as the main database.

This watchdog is a local component. A full filesystem shared by its outbox,
host power loss, a dead timer or a broken notification service needs independent
supervision. Put its storage/receiver in a separate failure domain where the
deployment requires that guarantee. Do not treat a same-host webhook or a
timer's presence as a complete operator alert path.

## Deployed qualification, 5 November 2026

`artifacts/m4-alerts-bdf3989b/result.json` and `verification.json` pass on the
owned Ubuntu 24.04 amd64 VM with packaged server SHA-256
`cef0916699fa8adef803c46e74d2a73f995156b15a550f5304283a0d3216794f`.
The Go runtime and rule bundle did not change. The test renders the sampler and
watchdog service templates with isolated paths/accounts and invokes the real
systemd oneshots. Timer templates are supplied; automatic scheduling and the
actual recipient's downstream integration still require deployment qualification.

Fourteen cases cover:

- Healthy scoped monitoring and a verified-TLS, exact-body application canary.
- Rejected invalid certificate/key reload while the previous certificate and
  enforcing traffic continue; healthy reload recovery.
- Alert receiver unavailable, then an incorrect acknowledgement, then retry
  from a new watchdog process. The same event ID is received twice and stored
  once before its exact acknowledgement drains the outbox.
- Unresponsive security/audit receivers, degraded health, durable pending
  delivery and recovery. Receivers are suspended/resumed: explicitly stopping a
  required systemd dependency would also stop the WAF and test another failure.
- Actual event-storage ENOSPC in a dedicated **16-MiB tmpfs**, without filling
  the VM's root filesystem. The attack stays blocked, one event write is
  explicitly unacknowledged, and health remains degraded after freeing padding.
  Controlled restart, replay and subsequent delivery pass. Restarting resets
  process-lifetime health counters; it does not recover the missing event.
- A real 182-second sampling pause, acknowledged missing-sample alert, resumed
  sampling and recovery. No clocks or evidence timestamps are changed.
- Evidence made unreadable to the unprivileged watchdog, then restored;
  the independent watchdog emits failure/recovery without modifying the record.

Twelve alert/recovery transitions are acknowledged, with one replayed identity
deduplicated. Three committed security events and all 33 final audit records
match their independent receiver bytes. The deliberately failed disk-full write
is recorded separately; it is not counted as committed or recovered evidence.
Private captured databases contain no monitoring/webhook bearer secrets.
The checker rejects seven invalid proof mutations.

Six watchdog tests pass on Windows and Linux; eight existing pilot tests pass
on Windows. These are synthetic collector tests, not pilot days. Failed lab
fixtures `m4-alerts-325abb6c` and `m4-alerts-73aa0d2a` remain retained: they exposed
staged-script traversal and overly broad template substitution errors, corrected
before the passing run. Captured sources identify the exact measurement version;
the runner subsequently also restricts retained SQL excerpt files to mode 0600.
The VM ends powered off and all evidence remains retained.

Recheck the recorded databases with:

```powershell
python scripts/check-alert-evidence.py `
  artifacts/m4-alerts-bdf3989b/result.json `
  --package artifacts/rule-candidate-5777d82f469c/openwaf-rule-candidate-linux-amd64.tar.gz
```

The archives include private lab credentials and must not be published. The
actual business host, recipient acknowledgement/notification, supervisor alerts,
capacity, independent review and 30 reviewed pilot days remain open.
