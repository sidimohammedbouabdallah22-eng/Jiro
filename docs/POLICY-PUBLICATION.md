# Policy publication and interrupted-write recovery

Policy activation first validates and compiles a complete replacement. It commits
an audit intent, writes an immutable revision snapshot, syncs that file and its
history directory, then writes/syncs a temporary active policy. The active-file
rename is the visibility boundary. Linux then syncs its parent before publishing
the runtime or reporting success. Newly created directory links are synchronized
up to their existing parent; unrelated traversal-only ancestors are not opened.
Existing policy/history parent entries are confirmed during startup.

## Failure classes

A failure before active-file replacement leaves the old file and runtime active.
A prepared snapshot remains an unreachable orphan. Revision allocation reserves
its number and never overwrites it. Correct the underlying error, reload the
current policy revision and retry. No automatic orphan/history deletion occurs.

If replacement succeeds but its directory sync fails, the error is
`policy publication durability is uncertain; restart required` and the management
API returns HTTP 503. The visible disk policy may now be the requested revision,
while traffic continues under the last activated runtime. The unused replacement
runtime is closed. The audit outcome is `uncertain`, not `failed` or `success`.
Health exposes `policy_publication_confirmed: false`; the corresponding fixed
metric is zero. Traffic readiness remains available.

Further policy writes, validation, rollback and committed-history queries are
refused in that process. Do not blindly retry a saved change or restore an old
credential backup. Preserve evidence and inspect the proposed visible policy and
its immutable history. Correct the storage fault and restart the gateway. Startup
verifies the active policy against its full recorded ancestry and confirms its
parent directories. A valid visible revision is adopted; a missing, corrupt or
inconsistent history causes refusal. If the operator instead chooses an older
policy, use a verified recovery procedure and preserve current authorization and
audit evidence. An ordinary account-backup restore can undo revocations.

After an abrupt process exit, SQLite may retain a hot sidecar. Cold backup refuses
that unsafe state. Recover the original store through the supported gateway open,
then stop it cleanly before a coordinated backup. Never delete the sidecar or
weaken that guard. Process-exit qualification checks restart, backup verification,
restore, candidate rehearsal and subsequent revision allocation at four boundaries:
completed snapshot sync, before active rename, after rename and after parent sync.
A killed operation never fabricates an acknowledged success outcome.

## Scope

Policy/history formats remain unchanged. Compatibility rollback can read the
state, but an older executable does not acquire this durability correction.
Directory synchronization is qualified on local Linux filesystems. Other
platforms retain synced-file/atomic-visibility and process-exit behavior only.
Process termination and injected I/O errors do not prove physical power-loss,
controller write-cache, network-filesystem or coordinated backup-directory
publication guarantees. M4 storage and pilot requirements remain separate.
