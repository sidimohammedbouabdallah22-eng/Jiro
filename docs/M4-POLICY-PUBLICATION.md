# Shutdown recovery and policy publication qualification

24 November 2026. The desktop/reference recovered, and the C7 policy/history
publication correction is deployed to the owned reference lab. M4 and business
pilot entry remain open. This does not promote previous endurance results.

## Recovery after desktop shutdown

The native startup runner found the owned VM aborted and cold-started it. Gateway,
collector, application driver, watchdog timers and the six Dolibarr/PrestaShop/
Keycloak containers resumed. Early samples correctly recorded unavailable services
while startup completed. The first healthy sample arrived 139.7 seconds after
boot. The observation gap between the previous sample and the first post-boot
sample is approximately 49.99 hours; it is not continuous pilot uptime.

Verified management/application HTTPS and negative hostname/CA tests pass. Required
administrator MFA policy, scoped assured SSO, revoked-token rejection and both
business canaries pass. Management/proxy certificates remain valid until February
2027. No new human phone-factor sign-in is claimed.

Telegram delivery initially timed out inside the VM; the outbox retained the
remaining recovery message. Subsequent DNS/TCP/TLS/API probes succeeded without
credential changes or weaker timeouts, and the normal watchdog drained the queue.
Fresh observation, alert/supervisor checks and the external heartbeat recovered.
This establishes a transient delivery failure/recovery, not a proved network root
cause. No queued alerts were deleted to clear health.

## C7 behavior

Snapshot data and its history directory are synchronized before active replacement.
The active file is synchronized before rename and its parent is synchronized before
runtime activation/acknowledgement. Newly created policy directory links are
synchronized up to the existing parent, while existing traversal-only ancestors
are left alone. Startup confirms policy/history parent entries and validates the
active revision's ancestry.

A pre-replacement failure retains the old policy/runtime. An unreachable snapshot
reserves its revision number. After a visible rename whose parent sync fails,
`ErrPolicyPublicationUncertain` latches in that process, the audit outcome is
`uncertain`, and policy/history API operations return HTTP 503 with a restart
requirement. Policy changes, validation and rollback are fenced. Traffic continues
with the last activated runtime; unused replacement runtimes are closed. Health
and the new fixed metric expose publication confirmation. Restart adopts only a
visible policy with a verified complete ancestry; corrupt/missing state is refused.
[Operator behavior and boundaries](POLICY-PUBLICATION.md).

## Tests and deployment

The full Windows Go suite and final targeted publication regressions pass. Native
Linux audit, affected gateway and recovery suites pass, including the four
process-exit boundaries, injected snapshot/active directory-sync failures, HTTP
classification, continued inspection, revision reservation and retry after restart.
The native process-exit tests also use the real CLI to verify cold backup, restore
and executable candidate rehearsal.

The first native attempt correctly refused backing up a crashed SQLite store with
a nonempty sidecar. The rehearsal was corrected to assert that refusal, recover
through gateway open, then close cleanly before cold backup. The guard remains
intact; the failure and successful rerun are retained.

The isolated business replica passes baseline/candidate/old-binary HTTPS, scoped
SSO, MFA policy, revoked-token and canary checks. Resource-aware upgrade rehearsal,
coordinated checkpoint verification and rollback preserve policy/current accounts.
The replica configuration is restored and the lab is stopped. The exact previous
reference executable also passes rehearsal against the actual deployment checkpoint.
Older executables retain their older durability behavior despite format compatibility.

Qualified package SHA-256:
`a6de6e8fc5e574cd870b73c633d773a93e9e2fad89605dd38cea444955f1baf4`.
Running Linux server SHA-256:
`785640c00e3f579f0f4698ce4a941c214028bcff12ba92a887f620800edf5879`.
Previous reference server:
`51c3b7682cd1c4039767152b01bf8a7cae84731faa5a70ddd2109c9ac1fc9d77`.
Policy revision 2 remains:
`350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94`.

The reference deployment takes a current coordinated cold checkpoint and qualifies
its actual process limits before replacing only the gateway executable. Its running
hash matches the candidate; policy/account bytes are unchanged and event export is
drained. Deployment-specific protocol checks and a fresh monitoring sample pass.
The previous executable/checkpoint and explicit binary rollback instructions remain
available. A separate override preserves the previous deployment override. No
credential checkpoint is automatically restored. A build-boundary marker separates
this build from earlier observation data.

Restricted evidence: `artifacts/m4-publication-20261124`. Native binaries were built
from the reviewed working tree, with source-file hashes bound to the eventual
commit. The new publication runbook is available alongside the tested package;
subsequent packages include it through the updated builder.

## Remaining work

C7's local Linux directory-sync/uncertain-publication correction is qualified.
These process-exit/injected-failure tests do not establish physical power-loss,
controller-cache, network-filesystem or all backup-directory publication guarantees.
Non-Linux runs cover file synchronization and process visibility only. Full CRS and
long capacity/endurance qualification are not renewed by this step. The original
HTTPS workload profile, independent review, deployment/retention requirements and
continuous business-pilot evidence remain open.

Next measure C3's full-history verification work under the mutation lock, preserving
ancestry/tamper checks, then continue cgroup-aware accounting and the original HTTPS
capacity/endurance replay. No new feature milestone or production-readiness claim
is introduced.
