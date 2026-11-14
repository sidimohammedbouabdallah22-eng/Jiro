# SQLite connection replacement qualification

14 November 2026. This follows the [EXTRA commit comparison](M4-COMMIT-STRATEGIES.md)
and remains part of M4-DUR-001 and M4-IO-016 qualification.

## Reproduced defect and correction

Startup-only PRAGMA setup did not survive physical connection replacement by
`database/sql`. A new regression closes idle connections and checks three real
replacement connections in both the sender and collector. Against the prior
source, each replacement resets synchronization to FULL (2), busy timeout to
zero, cache size to -2000 and maximum page count to 4,294,967,294. The intended
eight-MiB test database cap is 2,048 pages. The adverse log is retained at
`m4-connection-policy-20261114/red.log` in the private lab artifacts.

The new `internal/sqlitepolicy` connector applies and reads back the required
connection-local settings on every physical open: EXTRA (3), 100-ms busy
timeout, -2048 cache size, the configured whole-page cap, and memory temporary
storage for the sender. A mismatch or setup error closes the physical
connection before it can be used. Setup honors the calling context. It adds
no global driver hooks and changes no database path or URI interpretation.

Application identity, schema checks, journal-mode setup/readback, database
leases and startup budgets remain in the sender/collector. Journal mode is
persistent; the connection-local settings are not. No configurable relaxation,
schema migration, acknowledgement extension, batch-window change or automatic
promotion of the new candidate is introduced.

Both real replacement regressions now pass, including effective page limits
and sender temporary storage. Fault-injection tests reject each ignored setting
and close a connection when setup is cancelled. Existing hot-journal rollback,
forced export replay and full-database recovery tests remain required.

## Candidate qualification

The isolated candidate is `rule-candidate-m4-connection-policy-20261114`.
Its source snapshot is assembled from the previously reviewed source plus the
six changed/new Go files, with a complete SHA-256 input manifest. Dependency
pins and the selected package remain unchanged. Qualification results and
executable identities must be recorded before accepting this candidate for
any operational profile.

Connection replacement tests establish effective runtime settings, not
hardware power-loss behavior. Component tests and CRS regression cannot close
the earlier integrated I/O stalls. Full application/endurance, upgrade/recovery,
deployment storage, independent review and pilot gates remain separate.

Windows full tests and vet pass, and native Linux full tests and vet pass using
this package's actual server/administrator executables and the legacy-reader
fixture. Both platforms pass all 5,193 CRS cases with zero failed, skipped,
ignored or errored cases. Native tests include backup/restore, schema migration,
legacy-reader rollback, coordinated export recovery and process-crash replay.
These are distinct from a deployment upgrade/rollback rehearsal against the
previous selected package, which remains required.

Package SHA-256:
`321ef2cb18811b6f5c85d412c12fa68ad1f5f9061701b2b1b92187bcfd8446d0`.
Server SHA-256:
`40f6fa8774c13f6bf35e6408ec7d13a2df30d3b7a8bdae173f793ec3d94ea73f`.
Collector SHA-256:
`e95af55eb5050283301cb9926039fe11994846dbf473a876261e4ccd24bad60a`.

Independent verification binds the package, all three executable digests and
source manifest. Comparing runtime inputs with the old selected package,
normalizing only CRLF/LF, finds exactly six changed/added Go files: the sender,
collector, connector and their three test files. The old selected package
remains byte-for-byte unchanged. No activation or endurance qualification is
claimed from these release regression checks.

## Integrated I/O screen

The untraced owned-lab run `m4-business-abuse-5964a8ed` passes all four 60-second
profiles: baseline, combined reference, deliberate I/O pressure and recovery.
The six prior file manifests are carried forward and verify. The shared-NAT
profile retains its 24-MiB client buffer, 192-KiB/s body rate, 5,120-KiB body
burst and upload reservations. Deadlines and responsiveness/resource budgets
are unchanged.

Independent captured-evidence checking reconciles 3,762 requests, 64 browser
sessions, forty exact files totaling 28,672,000 bytes, and 1,172 security
occurrences in 351 identical sender/receiver records. There are zero ingest
timeouts, dropped or failed writes, or export failures; the outbox is empty.
The cumulative commit maximum is 1,625.514 ms. All prior files verify, policy
is restored and the owned lab stops cleanly.

| Phase | Navigation p95 ms | Workflow wave p95 ms | File p95 ms |
|---|---:|---:|---:|
| Baseline | 2,015.585 | 7,927.424 | 4,036.164 |
| Joint reference | 1,720.600 | 9,341.795 | 4,856.123 |
| Joint I/O | 1,427.957 | 9,807.856 | 3,743.904 |
| Joint recovery | 1,397.845 | 8,924.863 | 3,719.309 |

Pressure performs 167 synced one-MiB writes with a verified sixteen-MiB file.
The independent checker verifies 252 phase status samples and 45 host samples.
Observed allocation CPU stays below 60% and peak memory below 2.23 GB in these
windows, within the four-CPU/four-GiB lab budgets. This is a short diagnostic,
not an endurance qualification or proof that the earlier seven-/twelve-second
stalls are fixed. No power-cut test, live business pilot or independent review
is claimed. Historical failed captures remain retained.

Next: rehearse the actual old/new package upgrade and backup-based rollback,
then run the full extended application/endurance sequence on this exact
candidate without relaxing budgets. Keep M4-DUR-001, M4-IO-016 and M4 open;
selecting the new package requires the outstanding operational evidence.

Follow-up: the actual prior/new package rehearsal and VM-interruption recovery
now pass, but extended joint endurance reproduces two acknowledgement timeouts
and a 7.735-second commit. The source safety correction does not close the
latency finding or promote the candidate. [Current proof and failed capture](M4-PACKAGE-PAIR-RECOVERY.md).
