# Corrective candidate qualification and reference deployment

20 November 2026. The corrective server is deployed to the owned reference lab.
M4 and business pilot entry remain open. This is a lab deployment, not production
approval. Prior capacity/endurance evidence is not promoted to this build.

## Exact subject

- Source: `b42872a87fdba193095e4f93ad50328aaf293449`.
- Package: `openwaf-m4-corrective-20261120-linux-amd64.tar.gz`.
- Package SHA-256: `af8a8ad616253da8054b4e6b6932e487bc2394267e276aa185ca4f2d0174e458`.
- Running server SHA-256: `51c3b7682cd1c4039767152b01bf8a7cae84731faa5a70ddd2109c9ac1fc9d77`.
- Previous server SHA-256: `20641e4d1f917aed34d0bd69eadbf07c1c82c6c883c0821284855c5b0c0320fb`.
- Policy SHA-256: `350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94` (revision 2).

The package includes the direct-upstream proxy fix, pre-activation application
buffer-share validation, isolated credential throttles and bounded untrusted
audit admission with reserved outcomes/recovery headroom. It also fixes a gap
found during upgrade qualification: offline probes previously used default
resource limits instead of the deployment's limits. Explicit profiles now require
a capability handshake and exact echo from the candidate. Bounds are validated
before MiB conversion. [Resource profile procedure](UPGRADE-RESOURCE-PROFILES.md).

## Evidence

The Windows Go suite passes, including real executable recovery rehearsals.
CLI flag validation also passes. Native Linux tests on the owned WSL2 replica
record 11 audit, 30 affected gateway and 22 recovery test/subtest passes. The
recovery suite receives the newly packaged Linux server and administrator CLI.
An eight-application fixture rejects the default 256 MiB profile and accepts
321 MiB, preserving its immutable checkpoint through upgrade and rollback.
These runs use `CGO_ENABLED=0` builds; race-detector qualification is not claimed.

The isolated replica uses restored business applications, verified cold security
stores and the current authorization overlay. Its baseline, candidate and binary
rollback all pass verified HTTPS, required administrator MFA policy, scoped
assured SSO, both business canaries, revoked-token rejection, incorrect-hostname
rejection and untrusted-CA rejection. Coordinated backup verifies; bundled old
binary rollback is prepared into a new destination. Switching back to the old
binary preserves current account permissions and policy, and the checkpoint
still verifies. The replica is returned to its original configuration and stopped.
A staging permission error was corrected before tests; executable directories
allow traversal while checkpoint/state files remain private. Runtime directory
permissions were adjusted before activation; the originally executed helper is
retained separately from its corrected reusable copy.

On the reference VM, a new stopped-service coordinated checkpoint captures the
actual current policy, accounts, audit journal, event store, collector and old
binary. Candidate rehearsal passes with the service's actual profile: 64 active
requests, 128 connections, 64 MiB buffer budget, 15-second default body deadline
and 30-second request deadline. Activation changes the gateway executable only;
the collector remains the previously qualified compatible build. The running
process hash matches the candidate. Deployment protocol checks pass, policy and
account bytes are unchanged, and event export is drained. A fresh sample after
deployment finds all monitoring, alert and supervisor checks healthy. The Windows
runner subsequently reports a successful external heartbeat.

The new executable resides under `/var/lib/owaf-joint-066eb686/m4-corrective-20261120`.
The previous executable and a verified checkpoint remain available. Recorded
rollback instructions remove the candidate service override and restore the old
active descriptor while keeping current state. Disaster restore is a separate,
explicit operation: automatically restoring an old account snapshot could undo
revocations. A deployment boundary marker records old/new hashes and timestamps;
the cumulative lab observation database is not an uninterrupted single-build pilot.

Restricted evidence: `artifacts/m4-corrective-candidate-20261120/`, including the
Linux qualification, native test logs, source deployment report and post-deployment
monitor report. A fresh human phone-factor sign-in was not requested or claimed;
the existing account/MFA state is unchanged. No new VM disk or image copy was
created. About 25 GiB remains free on the host.

## Remaining gates and next action

S2's total trusted audit-capacity/archive lifecycle remains open. A physically
full legacy journal still fails privileged operations closed; the new admission
limits do not reclaim or delete records. Next qualify warning-to-maintenance and
archive/recovery with durable export accounting and crash-boundary tests. C7
publication/directory-sync semantics and C3 history work remain reviewed follow-ups.
Then resume cgroup-aware accounting and capacity/endurance replay on the original
HTTPS/identity profile. Full CRS/long-load qualification, intermittent-host pilot
limitations, independent review and the 30-day business pilot remain separate
requirements before M4 exit.
