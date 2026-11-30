# M4 review packet for candidate 195891d

This packet identifies the deployed reference artifact and the remaining
decisions for M4. It can be shared with a reviewer after the maintainer chooses
one and verifies the recipient. Installation, application and authorization
state stays in restricted local evidence. The reference continues as lab
observation.

## Review subject

- Source commit `195891d4f157354b352705c9d9042af8c11f18d1`
- The packaged executable records Go 1.27.3, Linux amd64, CGO disabled, and a clean source tree.
- Package SHA-256 `22e1d8430e86f7fcf757b686ce5ddeb2150085a7611c7b4408b2e038b1c5c390`
- Running reference gateway SHA-256 `6931abf12bce2ccc4aeaecc68a869ccaafabdb603a3de44b423dde6be307b226`
- Policy revision 2, SHA-256 `350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94`
- Owned Linux amd64 reference VM with Dolibarr, PrestaShop, dedicated event
  collector, private-CA HTTPS, Keycloak and off-host heartbeat.
- Initial reference cutover and rollback checkpoint are documented in the
  [cutover record](M4-ADMIN-CUTOVER.md). Isolated path-rule and shared-IP block
  acceptance is documented in [traffic and access](TRAFFIC-AND-ACCESS.md).

## Review priorities

The [full review handoff](INDEPENDENT-SECURITY-REVIEW.md) defines the runtime
boundaries and expected reviewer evidence. For this package, inspect these
changes alongside the underlying trust model.

| Area | Review questions |
| --- | --- |
| Path access | Does priority stay deterministic across exact and prefix rules? Does the public decoded path have the same meaning at the upstream? Do allow decisions preserve inspection and validated client identity? |
| Temporary client blocks | Can only a permitted administrator create or release one from eligible evidence? Are stale revisions, ambiguous identities and shared addresses handled as the console describes? Is scope visible, audited and bounded? |
| Rate proposals and approval | Are samples representative and ceilings supplied from actual tests? Does the replay bind the application, revision and workload? Do approval and rollback keep their audit and concurrency guarantees? |
| Events and recovery | Do filters honor application assignments? Do export receipts and occurrences reconcile across restarts? Does rollback preserve the right policy history and avoid reviving revoked credentials? |
| Downstream Coraza | Confirm the upstream pin, equivalence assumptions and fallback in the downstream optimization. Assign an owner for upstream updates and review of patch changes. |

The reviewer should cite exact source hashes, record evidence and limitations,
and identify any finding that blocks deployment. The maintainer must resolve
or formally disposition findings and obtain an independent retest of blocking
fixes. Internal test results in this packet support that review.

## Reference business workload

The activated `195891d` package passed a ten-minute read-only workload on the
reference VM at policy revision 2. It completed 300 Dolibarr invoice queries,
150 storefront home requests and 150 storefront catalog searches. All 600
business requests returned HTTP 200 and passed content checks. Business p95
latency was 300.7 ms overall and 382.9 ms in the slowest minute. There were no
unexpected business refusals or timeouts.

Ten separate benign routing checks used an unconfigured hostname and returned
the expected HTTP 421. The sender and collector agreed on all ten event IDs,
payload bytes and occurrence counts. Sender enqueued and acknowledged counts
increased by ten, with an empty outbox and zero export failures. An offline
copy of the coordinated checkpoint verified both SQLite stores and collector
receipt digests. Measurement inputs were recomputed from the request and
resource ledgers.

The reference gateway used one guest vCPU. Across 60 resource samples, gateway
cgroup peak memory was 66.61 MiB, average gateway CPU use was 0.0108 cores,
and guest available memory stayed above 2,340 MiB. The gateway and collector
did not restart during the workload. A short post-run coordinated capture
restarted both on the same binaries. Management HTTPS, both business canaries,
OIDC discovery, storage health and an empty export queue passed again.

Before the successful run, storefront home and catalog search returned 302
redirects to HTTP although the health canary passed. Enabling SSL for the owned
PrestaShop storefront corrected both routes. The original SSL settings are
retained in restricted recovery evidence. The harness now uses the authenticated
status API during the run and checks database receipts on an offline copy.
A missing cgroup CPU-limit file no longer stops observation of CPU usage.

Evidence is under `artifacts/m4-admin-package-195891d/reference-soak-efad5cb7`
in the candidate worktree. The checkpoint manifest SHA-256 is
`30a06bb0a6865d8847fc4d5f70d7f1e464b70d69f2883e2113fec6162b4ab52f`.
The workload used one business request per second on average. It provides
exact-build reference evidence for these routes and leaves the selected
deployment's peak load, full business workflows and 30-day review open.


## Entry gate status

| Gate | Current reference evidence and remaining decision |
| --- | --- |
| Host stability | The existing desktop can run lab workloads and recover from tested startup, network and logon interruptions. Continuous availability for the business window requires a confirmed host and maintenance plan. |
| Capacity | The new package passed an isolated cutover rehearsal and the read-only reference workload above. Customer workload and headroom acceptance remain open. Select representative traffic, body sizes, authorized peak concurrency and allowed failure budgets. |
| TLS and identity | Reference private-CA name validation, provider discovery and scoped SSO passed. The business deployment needs its own DNS ownership, CA trust, provider configuration and direct-origin access checks. |
| Administrator recovery | Prior phone-factor recovery and fresh-OS sign-in were verified. Acceptance on this build verified enforced MFA policy and scoped SSO. Named business administrator factor custody, credential rotation and independent recovery must be reviewed for the deployment. |
| Business recovery | The reference coordinated WAF/collector checkpoint and both executable rehearsals passed. Prior combined application restore is source-bound. Confirm the actual deployed app data, encrypted backup, separate restore destination and rollback window. |
| Operator alerts | The reference Telegram fault/recovery and external heartbeat drills were previously confirmed. Bind the named business recipient and fault/recovery receipt evidence to the selected deployment. |
| Off-host supervision | Reference heartbeat delivery and local watchdogs are live. Review the observer and recipient on the pilot's separate failure domain and record recovery. |
| Independent review | Packet prepared. An appointed independent reviewer and signed-off evidence are pending. |

The 30-day observation clock begins after the bound deployment reviews and live
entry preflight pass. The pilot requires daily operator review of workflow
failures, false refusals, suspicious passes, event delivery and alerts. Document
exclusions and preserve failed windows. See [pilot procedure](PILOT.md) and
[deployment preflight](DEPLOYMENT-PREFLIGHT.md).

The next decisions requiring the maintainer are the continuously available
host, accountable daily reviewer and independent security reviewer. The
deployment-specific records should follow those decisions. No decision or
review approval is inferred from historical lab results.
