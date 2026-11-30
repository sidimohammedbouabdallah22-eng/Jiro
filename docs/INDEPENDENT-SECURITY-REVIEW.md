# Independent security review handoff

M4 requires a reviewer independent of the implementation author, documented
coverage and resolution of release-blocking findings. This handoff is review
preparation only. No reviewer has been appointed and no independent security
approval is recorded here. Automated capture verification is not that review.

## Identify the reviewed artifact

Record the reviewer, dates, source revision, dependency pins, build inputs,
package and executable SHA-256, deployment topology and exclusions. Keep the
reviewed source snapshot available. Distinguish runtime changes from later
operator-tooling and documentation changes: a current checkout is not proof of
which source produced an earlier executable.

The reference lab's activated administrator candidate is identified in the
[current candidate review packet](M4-ADMIN-CANDIDATE-REVIEW.md). The
retention-index qualification below is a historical evidence set.

An earlier M4 qualification target is the retention-index package with SHA-256
`29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9`;
its server has SHA-256
`20641e4d1f917aed34d0bd69eadbf07c1c82c6c883c0821284855c5b0c0320fb`.
The earlier `d8414dc6...` package remains historical evidence.
[The current entry review](M4-PILOT-ENTRY-REVIEW.md) binds the live policy and
identifies deployment-specific gaps.
Its private candidate directory retains the source snapshot, source identity,
build logs and platform/CRS results. Have the maintainer provide a sanitized,
hash-bound export of those inputs; do not give reviewers the entire artifacts
directory. It contains live lab credentials, backup state and private captures.
Public source preparation and its privacy scan do not establish build provenance
or security correctness. Dependency versions and local replacements must be
checked in the source actually under review.

## Review scope and challenge cases

Use [the security contract](SECURITY_CONTRACT.md), [application boundaries](APPLICATIONS.md),
[operating limits](REGRESSION-AND-OPERATING-LIMITS.md) and the actual code together.
Resolve contradictions against observed behaviour; do not approve a claim solely
because it appears in documentation or has a test named after it.

| Area and source | Claims to challenge | Required review evidence |
| --- | --- | --- |
| Connector and routing: `internal/gateway/gateway.go`, `routing.go`, `identity.go`, `upstreams.go` | Host/SNI/authority isolation; trusted-proxy boundaries; framing and canonicalization; request/response inspection; accepted-body preservation; cancellation, streaming and upgrades; fail behaviour | Raw real-listener requests and independent backend accounting for malformed, ambiguous and cross-application cases; explicit unsupported protocols and inspection gaps |
| Rule construction: `internal/gateway/config.go`, `exceptions.go`, `applications.go` | Application/method/route/field/source/expiry scopes; consistent inspection and forwarding; rule-mode semantics; atomic policy activation | Benign/attack pairs on both sides of each scope boundary; rejected activation/restart and in-flight revision tests; documented false-negative limits |
| Downstream engine: `third_party/coraza/internal/operators/rx_ascii_guard*.go`, `rx.go`, upstream manifest and ADR-0062 | The ASCII necessary-condition guard cannot reject a value the original matcher would match; capture/binary-regex semantics and Unicode fallback remain intact; bounded analysis and maintenance provenance | Independent algorithm review and differential/adversarial cases, including case folding, alternation, optional/empty patterns, invalid UTF-8 and budget fallback; review full CRS accounting/adaptations and the baseline-disabled comparison |
| Authentication and authorization: `internal/gateway/admin.go`, `authentication.go`, `authorization_admin.go`, account/passkey/security handlers and `internal/accounts/` | Deny-by-default routes; role/scope/application restrictions; CSRF/origin/cookie boundaries; token revocation; password/MFA/passkey recovery; exact OIDC issuer/subject binding and session invalidation | Endpoint/method/role/scope matrix with negative cases; replay, cross-account and stale-session tests; outage/recovery and recovery-credential rotation; explicit provider-revocation/session limitations |
| Availability: `internal/gateway/resources.go`, `traffic_controls.go`, `body_reservation.go`, body handling and upstream pools | Body/connection/buffer/admission limits reclaim resources; untrusted forwarded identities do not evade limits; shared-NAT uploads remain usable; expensive synchronous inspection is bounded by the supported profile | Slow/abandoned requests, varied and Unicode bodies, multiple peers and applications, backend stalls and persistent-connection faults; latency and per-window headroom, not aggregate throughput alone |
| Durable records: `internal/eventstore/`, `internal/adminaudit/`, `internal/eventcollector/`, gateway audit/event integration | Flood aggregation accounts for occurrences; acknowledged records survive faults; retries are idempotent; full/unavailable storage is visible; access filtering and retention do not expose other applications or secrets | Exact request/occurrence/record accounting, acknowledgement loss/replay, process/power interruption, corruption/quota failure, cross-application reads and privacy inspection; disclose local-host tampering limits |
| Policy and operational recovery: `internal/gateway/history.go`, `internal/operations/`, credential publication and Linux packaging | Policy leases/revisions and restore paths fail safely; no traversal/link escape; incomplete stages cannot activate; credentials and enrolled factors survive intended restore; rollback uses the exact artifact | Malformed/tampered backup and interrupted publication cases; fresh-destination coordinated restore and upgrade/rollback; permissions, binary identity and sidecar-state checks |
| Transport and release operations: `internal/certificates/`, gateway certificate integration, `deploy/linux/`, `scripts/qualify-rule-update.py` | TLS name/trust/expiry/reload checks; management reachability; service confinement; explicit engine/CRS pin and downstream patch ownership; review before promotion | Wrong-name/untrusted/expired chain and failed-renewal cases; deployment-specific recovery; dependency/patch update rehearsal and artifact provenance; distinguish local review attestations from signed releases |
| Pilot entry and observation: `scripts/deployment_preflight.py`, `pilot.py`, alert/watchdog helpers | Lab/legacy evidence cannot become business evidence; reviews bind the deployment; live checks and failures remain bounded; alert loss and sampler/watchdog loss are detectable | Tampered/stale/mismatched evidence, changed deployment and failed live health; actual recipient fault/recovery receipt and separate failure-domain observation; explicit local-operator trust assumptions |

Read the corresponding tests as supporting evidence, then develop independent
cases. Exhaustive test success is not a finding that exploitation is impossible.
Application authorization bugs, application patching and backend bypass exposure
remain the application's/deployment's responsibility; demonstrate those
boundaries rather than claiming the WAF repairs them.

## Unresolved boundaries to retain

- The Linux lab has retained kernel-panic and multi-vCPU boot failures. Short
  successful runs do not resolve platform stability.
- Synchronous regex work is not preempted by an HTTP context deadline. Unicode
  and varied bodies can retain expensive baseline work. CPU/process isolation
  and the actual workload/headroom envelope need measured acceptance.
- A shared machine, two VMs on that machine and a receiver on that machine do
  not demonstrate independent power/network/host availability or human receipt.
- Administration and traffic share a process. High availability and independent
  data/control-plane operation are not established by SQLite recovery.
- Local review files, hashes, host observations and evidence databases are not
  independently authenticated or resistant to a privileged host owner.
- ARM64 remains experimental. Tested amd64 behaviour does not qualify another
  architecture, deployment or protocol.
- A real reviewed 30-day business pilot has not started. Lab and synthetic time
  do not satisfy it.

## Reviewer deliverables and disposition

For each area, record examined source/artifact identities, tested assumptions,
reproducer/evidence references, coverage exclusions and unresolved uncertainty.
Each finding needs impact, prerequisites, affected versions/configurations,
severity rationale, suggested mitigation and a regression that demonstrates
the fix. Retain failed evidence and the reviewer's retest result. Keep exploit
details private through the process in [SECURITY.md](../SECURITY.md).

The maintainer records ownership and disposition for every finding. Release
blocking findings need remediation and independent retest before pilot entry;
untested or uncertain areas stay explicitly unverified. A new runtime artifact
requires the relevant qualification to be repeated against its new identity.
Final approval must state the supported topology/workload and residual risks,
not a generic claim that Jiro is secure or suitable for every SME.

Only after those actions may the reviewer supply a deployment-scoped review
record for [preflight](DEPLOYMENT-PREFLIGHT.md). The tool's reviewer-name check
does not authenticate the person or prove the review occurred. The named
maintainer remains accountable for accepting the evidence and release scope.

Next, assemble sanitized inputs for the current exact candidate and a selected
reviewer. Complete selected-profile qualification and the remaining entry work.
Selecting/contacting a reviewer and accepting a deployment remain explicit
human decisions.
