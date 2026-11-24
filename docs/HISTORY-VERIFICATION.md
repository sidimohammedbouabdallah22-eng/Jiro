# Policy history verification and concurrency

History and snapshot reads capture the immutable runtime serving at request start.
They verify every reachable ancestor against its revision, parent ordering, policy
checksum and configuration constraints. The root checksum must also match the
captured runtime. No decoded-policy cache or timestamp/size-only trust shortcut is
used. Selecting a recent snapshot still verifies its complete ancestry before
returning it; an invalid older ancestor causes refusal.

Verification streams snapshots. History retains revision metadata only; snapshot
selection retains the selected policy only. Snapshot files must be regular files
of at most 256 KiB. The reader checks file identity and bounds its allocation/read;
symlinks, oversized files and a detected size/identity change are rejected.
These are local integrity checks, not signatures proving history against a
privileged host operator who can rewrite complete valid histories.

History work does not hold the policy/identity mutation mutex. Only one full
history verification may run per gateway at a time. Another history/snapshot scan
or rollback verification receives a retryable HTTP 409 rather than queuing or
starting another memory-heavy scan. Current UI history/compare operations report
that error; retry after the active scan completes. Existing traffic, health and
configuration reads are separate from this scan slot.

A read returns a coherent view pinned at its start; a concurrent successful policy
change may make that view older than the current live revision. Existing revision
compare-and-swap rules still apply when submitting changes. Rollback verifies its
target outside the mutation lock, then reacquires the lock and checks the exact
captured runtime before building/persisting. A concurrent policy change causes
conflict rather than being overwritten. Current account/application constraints
are rechecked by activation. Existing already-authorized-request behavior during
credential revocation is unchanged.

Publication uncertainty takes precedence over a busy scan and is checked again
before returning verified results. Policy changes and history remain fenced until
verified restart in that state. Typed uncertainty errors retain HTTP 503 even if
wrapped error/path text happens to contain ordinary conflict wording.

The 1,000-snapshot ceiling, orphan reservation and explicit history migration
requirement remain unchanged. No history deletion or automatic compaction is
introduced. Full verification still costs CPU, allocation and disk reads, and a
slow/storage-faulted scan can occupy the single history slot. This change removes
mutation-lock contention and reduces retained policy bodies; it is not a general
history-query speedup or a substitute for capacity qualification.
