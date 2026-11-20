# Stopped-service audit capacity recovery

`waf-admin audit-archive` provides explicit Linux maintenance for a bounded audit
journal. It retains the complete old journal, obtains fresh acknowledgements for
those exact bytes, and installs a small successor linked to the old terminal hash.
It never deletes an archive or rewrites policy, accounts, MFA, tokens, security
events or collector state. It is not automatic log rotation or a retention policy.

## Before maintenance

Review `audit.capacity_warning` in status (warning at 80%); traffic readiness is
separate from management maintenance health. A physically full journal can refuse
privileged login and writes. Plan maintenance before the recovery headroom fills.
Use a dedicated, independently operated audit receiver and private credential.
The same destination is required for an export-bound journal. Unbound journals
require an explicit destination for this operation; their future live export
configuration is not silently changed.

Take a coordinated current-state checkpoint using the backup runbook. Retain the
receiver's current durable database separately. Check free space on both archive
and active filesystems: a full segment adds up to 32 MiB of retained local data,
plus small metadata and a successor. The receiver needs its own storage headroom.
Archives accumulate until an operator applies a separately reviewed retention
policy. Export acknowledgement alone never authorizes their deletion.

Use a protected existing archive parent, preferably with a separately backed-up
storage volume. The command does not create missing parent directories. Substitute
the actual unit, policy, receiver and credential paths for this example:

```sh
sudo install -d -m 0700 /srv/jiro-audit-archives
sudo systemctl stop openwaf.service
sudo waf-admin audit-archive \
  -config /var/lib/openwaf/policy.json \
  -audit-file /var/lib/openwaf/policy.json.audit.jsonl \
  -out /srv/jiro-audit-archives/maintenance-20261120 \
  -export-url https://audit.example/v1/events \
  -export-token-file /etc/openwaf/audit-export-token \
  -timeout 10m
sudo waf-admin audit-archive-verify \
  -backup /srv/jiro-audit-archives/maintenance-20261120
sudo systemctl start openwaf.service
```

Only restart after the command reports `durable: true`. Check management health,
capacity warning, current authentication/authorization, event export and watchdogs.
A bound successor retains the original destination binding, so the service must
retain its existing audit-export settings. Receiver credentials/URLs are never
stored in the archive manifest; it stores the destination URL's SHA-256.

## Publication and retry guarantees

1. The command acquires stable policy and journal leases. A running gateway or
   journal writer causes refusal. Lease files are never unlinked. Newly created
   leases inherit the corresponding state owner's UID/GID with mode 0600, allowing
   service restart after root maintenance on a fresh restore. Existing lease
   inodes and ownership remain unchanged.
2. It copies the complete canonical journal to private staging, synchronizes it,
   verifies the chain and replays that exact copy to the receiver. The receiver
   must acknowledge every batch completely. An outage, partial acknowledgement,
   wrong bound destination, corrupt source or full archive filesystem leaves the
   active journal unchanged. Process-lifetime exporter counters are not reused.
3. It creates a private manifest binding source ID, bytes, SHA-256, record count,
   terminal hash, destination hash, acknowledgement time and successor seed hash.
   The seed begins with `audit.archive.continued`, carrying the archive ID and old
   terminal hash. A bound source also retains its export-binding record. A fresh
   first-record hash gives the successor a different export source ID.
4. It publishes the archive without replacing an existing directory, then syncs
   that directory and its parent before touching the active name. It writes and
   syncs a sibling successor file with the active journal's owner and private
   permissions, atomically replaces the active name, and syncs its parent.
5. Publication/sync uncertainty is reported explicitly, not as a rolled-back
   operation. Keep the service stopped and repeat the exact command with the
   **same destination**. A valid prepared archive can complete without replaying
   an old process cursor. If the active successor already contains new records,
   the command verifies its full chain and seed prefix and preserves the suffix.
   If the old active journal changed since preparation, it refuses to replace it.

Do not manually copy `successor.jsonl` over a running journal. Do not restore an
old account checkpoint as a shortcut to reclaiming audit capacity. Such a restore
could undo revocations. Interrupted staging may leave private `.jiro-audit-*`
files; preserve them for diagnosis and review before removing orphaned artifacts.
They are never interpreted as an active journal or automatically deleted by retry.

## Retention and disaster recovery

Each immutable bundle contains `manifest.json`, `journal.jsonl`, `successor.jsonl`
and empty stable lease files. Verification checks bounded regular files, exact
member hashes, canonical old/new chains, source/destination identity and the
predecessor link. Unknown members, links and malformed manifests are refused.
The manifest records a completed receiver acknowledgement, not a promise that the
receiver will retain that database forever or proof against a privileged host
rewriting all local files.

**A normal WAF checkpoint includes the active journal, not external archive
bundles or the independent audit receiver.** Retain and encrypt all archive bundles
separately, preserve their catalogue and manifest hashes off the WAF host, and
back up the receiver under its own policy. Across repeated archival, the next
bundle's old genesis carries the prior archive ID and terminal hash. Keep the
whole sequence to review complete administration history. Restoring only a WAF
checkpoint preserves the active predecessor link but cannot reconstruct missing
archives. Use only one active copy of any restored sender identity.

Atomic replacement/directory synchronization is supported here on Linux only.
Windows may verify/replay an archive but rotation fails closed before changes.
Synthetic failure/process-exit tests and owned Linux qualification do not establish
physical power-loss or arbitrary storage-controller behavior. No automatic pruning,
cloud retention, archive key management or distributed receiver availability is
provided by this command.
