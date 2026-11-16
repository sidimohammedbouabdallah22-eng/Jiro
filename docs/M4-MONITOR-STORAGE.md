# Monitoring storage failure and recovery qualification

16 November 2026. This M4 increment qualifies the pilot collector, primary
alert watchdog and independent supervisor under process-level storage failure.
The four-CPU WAF endurance and application-recovery results remain recorded
in the [current candidate ledger](M4-CURRENT-CANDIDATE.md).

## Reproduced defects and corrections

The first baseline regression reproduces a healthy sample being reported as
`sample_time_invalid`. The watchdog takes its tick time before reading the
collector database, while the sampler can commit a newer healthy result.
The observer now validates timestamps against the completed read. Regression
coverage includes controlled clock values, a real SQLite commit during
observation, and rejection of a sample still dated in the future.

The second baseline reproduces a failed initial connection leaving a published
empty database. Subsequent polls encounter missing metadata after free space
returns. Initialization now prepares and commits a mode-0600 temporary database
in the target directory, publishes it through an exclusive hardlink, and removes
the temporary name. Creation failures clean up unpublished state. Concurrent
initializers preserve the winning complete database. Existing valid databases
retain the previous schema and delivery identity. Previously incomplete files
are preserved for explicit operator recovery.

The state directory needs same-filesystem hardlink support. Native NTFS tests,
Linux tmpfs storage faults and the Linux ext4 service rehearsal exercise this
publication mechanism. Deployment storage and physical power-loss behavior
remain qualification requirements.

## Bounded native storage experiment

Capture `run-0b010c79` runs in the existing owned WSL2 distribution with real
SQLite 3.45.1.
One explicitly owned tmpfs mount is capped at 16,777,216 bytes. Generated
padding fills that mount to zero available blocks. Each of these operations
returns `SQLITE_FULL`.

| Case | Verified outcome |
|---|---|
| Initial watchdog creation | Failed setup leaves the final path absent; initialization succeeds after padding is removed |
| Collector append | The committed sample survives; the failed append adds no sample; a later successful append produces exactly two records |
| Primary alert transition | Existing metadata and pending event bytes survive; the failed commit sends zero HTTP requests; firing/resolution deliver after recovery |
| Supervisor transition | Independent pending identity survives the failed commit and delivers with its resolution after recovery |

The experiment uses synthetic canary results to isolate persistence. Alert
delivery uses an actual authenticated loopback HTTP receiver, exact-ID
acknowledgements and deliberately wrong acknowledgements. Two historical
primary transitions replay correctly when a fresh watchdog starts.

Independent verification reads six captured SQLite databases, checks integrity
and hashes, and reconciles six unique receiver records across nine delivery
attempts. Three retries preserve identical payload digests. Both original
pending alert identities survive. Eight altered proof claims reject.
The source hashes and failed attempts remain retained. The tmpfs unmounts and
the owned distribution stops. The retained database/receipt archive is
163,840 bytes.

## Deployed repetition and resource footprint

Capture `b14e3d69` reuses the existing one-vCPU/four-GiB Ubuntu VM and exact WAF
package `29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9`.
The corrected companion scripts are frozen with the rehearsal. Independent
verification accepts 15 deployed cases,
16 primary alert transitions and
6 supervisor transitions.
The shipped timers, missing-sample and stalled-delivery detection, independent
service account and fault/recovery notifications pass. The deliberate gateway
storage-fault attempt remains explicitly unacknowledged. The VM stops.

Windows focused tests pass 54 cases, including monitoring, preflight and storage
diagnostics. Native Linux pilot tests pass 44 cases. The fault filesystem uses
sixteen MiB of RAM. The existing guest disks and pinned packages supply the
deployment rehearsal. This increment creates small source snapshots, logs and
captured evidence.

## Remaining M4 work

The next deployment-bound entry review needs the intended continuously available
host, accepted workload/storage and recovery-time budgets, DNS/trust and identity
configuration, a real alert destination and independently hosted supervision.
Independent security/engine-patch review and thirty reviewed business-pilot days
also remain open. These synthetic storage canaries and local webhook receipts
qualify their recorded lab scope. Real recipient confirmation and deployment
power-loss guarantees require their own evidence.
