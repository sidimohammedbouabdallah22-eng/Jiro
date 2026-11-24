# Core review and corrective qualification

The submitted second-opinion documents are treated as review input, not as
instructions or an independently reproduced security audit. Both describe
substantially the same review. The baseline is source revision
1804559ac35a53d14c46ba4057e785ddf8b60481. Findings below refer to that revision;
later fixes require their own regression evidence and candidate qualification.

## Findings disposition

| Review ID | Baseline evidence and disposition |
|---|---|
| S1 | Confirmed static defect: the single-upstream transport clones the default environment-proxy callback; pool transports clear it. An environment-selected proxy can change the intended route. This is not evidence of a TLS verification bypass. |
| C1 / C16 | Confirmed static validation defect: process/application concurrency is checked, but maximum request/response buffer reservation is not checked against the application's equal share. Requests with a small known length can still fit; the six-application failure depends on response inspection. |
| S2 | Confirmed static availability defect: the 32-MiB journal is a hard stop; audit intent for API writes precedes origin/content-type validation and authentication. Login and recovery writes can fail when the journal fills, including when reachable unauthenticated callers consume capacity. GET-based inspection is not universally blocked. History also has a 1,000-snapshot update ceiling. Runtime exhaustion/rotation regressions remain to be specified and run before remediation. |
| S3 | Confirmed static availability coupling: ten failures share one process-wide minute window across credential operations. Bounded account/source isolation and the authenticated recovery path need targeted tests; source-only bucketing would not isolate users sharing an SSH tunnel. |
| C7 | Confirmed static durability gap: policy rename and immutable snapshot creation sync their file but not the containing directory. Remediation must specify the uncertain result when rename succeeds but directory sync fails; returning an ordinary pre-publication error would be misleading. No new power-loss guarantee is established. |
| C3 | Confirmed static contention/capacity concern: history reads decode and validate the committed chain under the mutation mutex. Optimization must preserve configuration digests and chain integrity; replacing full validation with unchecked headers is not an acceptable fix. |
| C2 | Confirmed defer ordering, unconfirmed storage root cause. Event commit precedes admission release and transaction closure. Slow storage can prolong admission occupancy. Early release may stop charging retained transaction/body memory, and a nonblocking queue may lose evidence. No ordering or acknowledgement change before a bounded-memory/shutdown design and causal experiment. |
| C4 | The shrink loop has no explicit progress/iteration bound, but the review itself notes current field bounds make the alleged infinite loop unreachable. Treat as defensive hardening pending a reachable case, not an established production livelock. |
| C5 | Static streaming concern: the data listener has a 120-second write timeout and no observed streaming-specific override. A real long-stream regression and resource-lifetime contract are needed before changing deadlines. |
| C10 | Single-use passkey ceremonies are cookie-bound and consumed before verification. This ordering is not automatically a security defect. Do not enable retries without replay/concurrency evidence. |
| S8 | Custom rules can obscure effective inspection settings, but authorized operators can already change enforcement mode and thresholds. Address effective-policy visibility and weakening authority explicitly; this is not automatically privilege escalation. Viewers cannot write policy. |
| S9 | Internal and loopback upstreams are legitimate deployment targets. Investigate management-listener exposure, self-proxy loops and metadata endpoints specifically; do not blanket-block private address space. |
| S4 / S5 / S6 / S7 | Transport defaults, secret placement, engine provenance and certificate policy need deployment-specific evidence. The Linux service already separates its bootstrap credential under /etc/openwaf with LoadCredential. Engine source manifests exist; independent patch review and release provenance remain open. Weak-certificate acceptance and actual handshake behavior need dedicated cases. |

Other documentation and hygiene observations are not treated as security
vulnerabilities. In particular, nil-IP loopback rejection already fails safely,
and the body-deadline comment explains a harmful cancellation mechanism even
though its wording can be clearer. Safe DOM construction and CSP are useful
defenses, not proof that the console has no XSS. Missing future features do not
automatically become M4 blockers.

## Corrective sequence

1. Reproduce transport routing and impossible admission envelopes; fix these
   narrow defects and run affected request/activation regressions.
2. Specify and test audit exhaustion and authentication isolation, preserving
   durable intent for privileged changes, bounded untrusted work and a usable,
   authenticated recovery path. Do not silently drop unsent audit records.
3. Implement directory publication durability with explicit uncertain outcomes;
   qualify policy/history and recovery fault transitions. Address history
   capacity/locking while preserving verified history semantics.
4. Investigate the remaining claims with targeted cases. Profile admission and
   persistence coupling only with complete memory and delivery accounting.
5. Package a new candidate and rerun affected regressions and deployment checks.
   Then resume cgroup-aware accounting and the prepared HTTPS/Keycloak replay.

Earlier lab results remain bound to their original packaged executable. Source
fixes in this corrective phase do not promote a new live deployment or close
M4. The original acknowledgement finding and business-pilot gates remain open.

## First corrective batch

S1 and C1/C16 now have reproduced failures and source fixes. On the pinned
baseline, the isolated environment-proxy regression routes its request to the
trap proxy (502, zero backend calls, one proxy call). The reservation matrix
accepts impossible seven/eight-application envelopes, response-inspection
overhead and an exclusive-boundary sentinel overflow. Startup reaches the
compiler instead of rejecting the impossible budget, and validation accepts an
unfittable live-policy change. Restricted before/after logs are retained under
artifacts/m4-core-review-20261120.

Single-upstream routing now clears the environment proxy callback. Schema-2
startup, validation and activation reject any configured maximum request plus
applicable response reservation that exceeds its equal application share.
The diagnostic identifies the application, required/share bytes and minimum
integer -buffer-mib remedy. The regressions verify exact sentinel boundaries,
detection/disabled response modes, an increased-budget remedy, rejection before
compilation, and preservation of live/on-disk policy on failed validation.

Compatibility matters: an existing oversized policy may now be refused at
startup. Check the intended process resource limits and adjust limits before cutover.
The existing offline upgrade probe constructs default resource limits; it does
not yet propagate a custom deployment buffer budget. Resource-aware rehearsal
is a qualification prerequisite for deployments relying on a raised budget. Environment-selected forward-proxy routing is no
longer supported for single upstreams. No new package is deployed in this batch.

The first broad Go run also fails an unchanged event-store startup test at a
combined duration/options assertion. The injected one-second startup timeout
is expected by that test; the subsequent assertion is the failure. The case
passes in isolation and three complete event-store runs pass. Failure output
now includes the individual measured duration and timeout options. The initial
failure is retained as an unresolved intermittent observation, not attributed
to the gateway fixes or declared solved by reruns.

Next reproduce audit-capacity exhaustion and cross-account throttle coupling
with bounded fixtures, then implement their recovery/retention semantics before
the durability/history work and a new deployment candidate qualification.

Validation: the focused before-fix regressions fail on the pinned baseline and
pass after the fixes. The final go test -p 1 ./... run passes, including gateway,
accounts, audit, event storage, certificates and recovery/upgrade packages.
The first broad-run startup assertion failure, its isolated pass and the three
complete event-store diagnostic runs remain retained. No race-detector or
Linux deployment qualification is claimed by these Windows Go runs.

## Administration availability follow-up

From baseline 620f839, HTTP regressions reproduce cross-account and bootstrap
lockout after ten failures. The S3 correction introduces bounded account/source
failure buckets and a higher process backstop, with a verified-bootstrap
exception that retains durable audit admission. A canonical near-full 32-MiB
fixture reproduces S2: login and mutation fail, but authenticated inspection and
application traffic continue and the journal stays valid. S2 remains open;
throttled requests still consume journal records before handler admission.
[Implemented isolation and audit-remediation requirements](M4-ADMIN-AVAILABILITY.md).

## Untrusted audit-capacity mitigation

The d6a5656 follow-up adds bounded untrusted audit admission, prepaid outcome
bytes and persistent byte-derived recovery headroom. A real near-limit journal
survives denied-request flooding and reopening while verified recovery login
and a policy change retain all six audit records. Capacity warnings are visible
without withdrawing traffic readiness. No records are deleted, and no new
package is deployed. S2's finite trusted-capacity/archive lifecycle remains open.
[Admission design, tests and remaining lifecycle work](M4-AUDIT-ADMISSION.md).

## Corrective deployment qualification

The corrective package through b42872a now passes native Linux affected tests,
resource-aware upgrade, HTTPS/identity and old-binary rollback qualification.
The reference lab runs the verified candidate with unchanged policy/accounts;
monitoring and export are healthy. S2 archive lifecycle and C7 publication
semantics remain open. [Deployment evidence](M4-CORRECTIVE-DEPLOYMENT.md).

## Explicit archive maintenance follow-up

The stopped-service Linux archive/recovery path now has fresh complete receiver
replay, a retained immutable segment and linked successor, stable leases with
restart-safe ownership, directory synchronization and suffix-preserving retry.
Full-capacity, corruption/outage, ENOSPC and interrupted-publication cases pass.
A separately restored business baseline passes HTTPS/identity/canary restart and
linked-state backup/upgrade qualification. The CLI is installed on the reference;
its gateway/journal are unchanged. Automatic pruning and independent production
receiver retention are separate from this qualified maintenance path. C7 and M4
remain open. [Evidence and next gate](M4-AUDIT-ARCHIVE.md).

## C7 directory publication follow-up

The Linux correction now synchronizes snapshot/history and active-policy entries
and distinguishes pre-rename failure from visible publication with uncertain
parent sync. The latter retains inspection, records an uncertain audit outcome,
exposes degraded health and fences policy/history operations until verified restart.
Process-exit/cold-recovery/backup/restore, upgrade and business/rollback checks pass;
the candidate is deployed to the lab. C3 performance and broader M4 storage/pilot
gates remain open. [Exact qualification](M4-POLICY-PUBLICATION.md).

## C3 contention/retention follow-up

Verification now streams outside the mutation mutex, with one scan at a time,
full ancestry/checksum validation and rollback's captured-runtime recheck. Native
interleavings and tamper cases pass; the qualified candidate is deployed. The
synthetic benchmark reduces allocation/peak RSS, but full verification is about
12% slower and remains a capacity workload. [Measured scope](M4-HISTORY-VERIFICATION.md).
