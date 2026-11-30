# M4 administrator candidate cutover

The owned Linux amd64 reference VM is running candidate `195891d` at
policy revision 2. Preparation on 30 November 2026 took a coordinated
checkpoint, restarted the prior gateway and collector, and rehearsed both
executables offline. The activation run took a second checkpoint and replaced
the gateway executable under systemd.

## Activation result

The gateway reached healthy management 1.685 seconds after the stop command.
The running digest and arguments matched the qualified candidate and the prior
service resource profile. The collector kept the same process and executable.
The policy and accounts matched the pre-switch hashes. The observation boundary
for this build is 30 November 2026 at 21:39:45 Africa/Algiers.

All 16 acceptance checks passed. Management HTTPS used the expected origin
and rejected an incorrect hostname and untrusted CA. Enforced administrator MFA
policy, the existing scoped SSO fixture, revoked-token rejection, OIDC discovery
and both real application canaries passed. The policy history and durable event
queries returned successfully. The candidate reported no preexisting temporary
blocks. A fresh post-switch sample confirmed healthy storage, drained event
delivery, alerts and watchdog supervision. The Windows runner sent a fresh
external heartbeat afterward. The gateway remained stable through these checks.

The activation checkpoint, distinct from the preparation checkpoint below,
has manifest SHA-256
`c7227133b8488dc6fffbc6dcaa5ed23a8a071304f20f8be43ce95166f27de6f5`.
It lives in `m4-admin-preflight-195891d-cbf230e0/checkpoint` under the reference
deployment directory. The original service unit and descriptor are retained in
`m4-admin-activation-195891d`. Activation uses the separate executable directory
`m4-admin-server-195891d`. Completion required no rollback or checkpoint
restore. Named administrator phone-factor sign-in and a sustained business pilot
remain separate evidence.

## Preparation inputs and checkpoint

| Input | Recorded value |
| --- | --- |
| Candidate source | `195891d` |
| Candidate archive SHA-256 | `22e1d8430e86f7fcf757b686ce5ddeb2150085a7611c7b4408b2e038b1c5c390` |
| Candidate server SHA-256 | `6931abf12bce2ccc4aeaecc68a869ccaafabdb603a3de44b423dde6be307b226` |
| Prior reference server SHA-256 | `8bf337d31fe5006707b0eb3c3dbf56912e25c1c324fc3276ae21493f451829df` |
| Guest staging directory | `/var/lib/owaf-joint-066eb686/m4-admin-preflight-195891d-4f90747d` |
| Coordinated checkpoint manifest SHA-256 | `3675ab730977c372c73cb42c2eadcbf0ab8cbfd4895703718fb66484f0a0b998` |
| Running process profile | 64 concurrent requests, 128 connections, 64 MiB buffer, 15 s body deadline, 30 s request deadline |

The restart and capture interval was 1.321 seconds from the first stop command
until both original executables were observed running again. The eight-member
checkpoint contains the active policy, corresponding history, accounts, audit
journal, sender, dedicated collector and original server. There were 888 audit
records and zero retained sender rows at capture. Those counts describe this
checkpoint. The manifest verifies all files. Both binaries accepted the same
checkpoint under the actual reference resource profile with identical offline
state reports. The captured descriptor and effective gateway unit are retained
privately beside the checkpoint. The candidate and backup directories are
root-only. Allow the service account to traverse a separate executable-only
directory at activation.

Fresh checks after restarting the original build verified management HTTPS,
required administrator MFA policy, both business canaries, OIDC discovery and
the published key set, healthy event storage, an empty export queue, and healthy
monitor, alerts and supervisor state. Interactive phone-factor or SSO sign-in
is a separate activation check.

## Maintenance sequence

1. Verify the exact reference VM, guest disk budget, approved maintenance
   window, active policy revision, effective server flags and running digests.
   Confirm no soak or pilot is using the deployment. Require healthy gateway,
   collector, business canaries and supervisor before changing services.
2. Freeze administration mutations until the initial acceptance checks pass.
   If the deployment has advanced since preparation, take a fresh coordinated
   checkpoint. Reverify the checkpoint and both executables with the current
   profile. Keep TLS, identity configuration, service credentials and business
   databases on their existing paths.
3. Copy only the verified candidate server into a root-owned, service-readable
   executable directory. Retain the prior unit override, active descriptor and
   binary. Stop the gateway and use a dedicated drop-in to replace its
   executable path while preserving all arguments, environment and privileges.
   Update the active descriptor atomically so recovery and monitoring select
   the same build. Reload systemd and start the gateway with the existing
   collector.
4. Verify the running executable through `/proc`, policy revision and account
   file hashes, management HTTPS, both business canaries, OIDC discovery and MFA
   policy. Exercise approved named sign-in or the existing scoped SSO fixture,
   verify authorization boundaries, and check that event queries and policy
   history return successfully. Wait for a monitoring sample recorded after the
   switch and check the sender queue, storage health and watchdog state.
5. Record the cutover time, health results and old/new binary hashes. Keep the
   prepared checkpoint and before-state paths. Confirm the reference is serving
   on the approved build before enabling ordinary administration changes.

## Rollback criteria

Stop the cutover if the running binary, policy, accounts or flags differ from
the approved inputs. Restore the prior executable if management or business
canaries fail, the expected identity/authorization checks fail, the service
restarts unexpectedly, or storage health and event delivery fail to recover.
Use a 120-second limit for initial gateway and business readiness. Allow up to
three minutes for a fresh healthy observer sample and export drain.

While the policy has no new path rule history, roll back the executable and
descriptor as a pair. Leave accounts, audit, and events on their current paths.
Recheck both business applications, management access and delivery, and record
the rollback timestamp.

The prior executable rejects history containing the new path rule field. Once
such a revision exists, restoring an older active policy revision can still
leave incompatible history. Keep this as an explicit checkpoint recovery
decision. Rehearse against the retained checkpoint and restore into a new
directory. Reconcile account changes and revocations since capture before
switching to restored state. A service failure never authorizes an implicit
credential rollback.

This preparation covers the reference lab deployment. M4 pilot and sustained
endurance evidence still need the exact activated build and its own observation
window.
