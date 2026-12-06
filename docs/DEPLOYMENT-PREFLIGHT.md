# Deployment-readiness preflight

This is an operator entry gate for M4, not a production-readiness certificate.
The current local reference remains blocked. Reference identity and coordinated
recovery, local Telegram receipt and external missing-heartbeat receipt are now
verified. Phone enrollment, supervised recovery and encrypted off-PC backup
readbacks now pass in the reference. Host stability, selected-profile capacity,
off-PC startup-repair delivery, physical-host recovery, deployment-specific
reviews and independent review remain open. The current fresh Ubuntu restore,
post-reboot automated checks and restored human phone sign-in pass. No business pilot or personal manual session has
started. The [current entry review](M4-PILOT-ENTRY-REVIEW.md) identifies the
remaining deployment-specific evidence and operator decisions.

## Inspect a native Linux Compose staging host

For the two-service Jiro Compose topology, run
`scripts/compose_host_preflight.py` on the staging host after starting the
gateway and collector. Run it from a source checkout or a preview bundle
that includes the checksummed `scripts` and `config` files. Older bundles
require the scripts from their source checkout. Give the script access to
the local Docker socket and the state mount metadata. On systems with a
restricted Docker socket, have the host operator run the preflight locally.

```sh
python3 scripts/compose_host_preflight.py \
  --compose-file /srv/jiro/compose.yaml --project jiro-staging \
  --gateway jiro --collector collector \
  --expected-image "$(cat /srv/jiro-staging-bundle/image-id.txt)" \
  --min-gateway-cpus 2.5 \
  --monitoring-manifest /etc/openwaf-pilot/manifest.json
```

Use the image ID from the verified bundle. Specify `--gateway-state` and
`--collector-state` if the service state is mounted somewhere other than
`/var/lib/jiro`. The report records the running image, non-root process,
read-only container root, inherited CPU quota and memory ceiling, effective
CPU set, process affinity, state filesystem type, and available capacity.
For the reference 100 ERP / 50 storefront repeat, `--min-gateway-cpus 2.5`
checks the ceiling against the rehearsal budget. The ceiling uses the lower
of the process affinity width and inherited CPU quota when a quota is set.
Missing quota accounting fails the optional check. Passing establishes the
configured ceiling. Available CPU under competing traffic and isolation from
the origins still need measurement. This inventory supports the topology where both
services use the same preview image and mount writable state.

The monitoring manifest enables existing scoped health and HTTPS canary
checks. The report also confirms that event export is configured and
reporting healthy. A completed collector receipt reconciliation still
requires the workload run. The preflight reads deployment state and emits
JSON. It starts no workload, creates no pilot window and changes no
container or credential. Exit 1 includes findings such as missing probes,
wrong image or a WSL environment. An inventory-only run is useful when
setting up an incomplete staging deployment.

Once the host preflight is clear, test the approved staging workflows and
capture the remaining deployment reviews below. The
[Compose workload rehearsal](JIRO-2.0-COMPOSE-BUSINESS-REHEARSAL.md) gives the
100/50 comparison profile and exact measurements from the owned lab.

## Run qualification inside a restricted network

An organization can have its own operator run the host preflight and load
generator on machines it controls. Hand over the verified preview bundle
and agree on the staging workflows, workload limits and stop criteria before
running them. Use staging data and accounts, keep management private, and
write the preflight JSON and workload captures to the operator's restricted
evidence directory. The reference 100/50 lab is a comparison profile. Pick
arrival rates, upload sizes and latency targets that represent the selected
deployment. [Capacity procedure](CAPACITY-QUALIFICATION.md)

If the organization approves sharing a summary, include the tested release
and image ID, test duration, aggregate workload, CPU/RAM budget, per-workflow
p95 and failure counts, upload verification, event receipt reconciliation and
any unresolved findings. Review the summary for internal names or other
restricted details before sharing. Keep raw request captures, application
data, credentials and full diagnostic reports inside the organization.
The [local feedback report](LOCAL-FEEDBACK.md) provides a shareable aggregate
alongside the operator's workload measurements.

The organization's authorized reviewer can inspect the full evidence on site.
Record the actual reviewer and coverage in deployment-scoped records. A
shared aggregate summary can guide follow-up engineering. Pilot entry still
requires the evidence and reviews described below. If an organization can
offer neither staging nor an internal operator, keep that deployment gate open.

## Deployment subjects and reviews

Copy `config/deployment.example.json` and `config/pilot.business.example.json`
into a restricted operator directory. Complete the actual deployment identity,
named operator, exact package/server/policy SHA-256 values, policy revision,
protected application IDs and HTTPS origins, management origin, optional HTTPS
OIDC issuer, and the real alert-route identifier. Example placeholders fail.
A route identifier is a reference, never a webhook secret or recipient payload.

Record stable SHA-256 host identities and failure-domain names for both the
protected host and observer. A failure domain means shared power, network or
host dependencies: two VMs on the same laptop are not independent observers.
Distinct labels are operator attestations; this tool cannot verify physical
separation. Do not invent different labels to bypass an unresolved dependency.

The following eight gates need separate JSON review records based on
`config/deployment-review.example.json`. Each requires scope `deployment`,
actual observation time as Unix seconds, named reviewer, review reference,
empty blocking findings, all exact observations true, and 1–8 supporting files.

| Gate | Required observations |
| --- | --- |
| host_stability | `continuous_availability_reviewed`, `endurance_passed`, `no_unresolved_platform_failure` |
| capacity | `abuse_fairness_passed`, `event_accounting_exact`, `headroom_accepted`, `representative_workload_passed` |
| tls_identity | `dns_verified`, `identity_configuration_reviewed`, `trusted_chain_verified`, `wrong_name_rejected` |
| administrator_recovery | `credential_rotation_tested`, `local_mfa_enforced`, `local_recovery_passed`, `recovery_credential_tested` |
| business_recovery | `restore_destination_reviewed`, `tls_and_factors_restored`, `upgrade_rollback_passed`, `waf_and_application_restore_passed` |
| operator_alerts | `fault_and_recovery_delivered`, `human_receipt_confirmed` |
| offhost_supervision | `observer_host_verified`, `sampler_and_watchdog_loss_detected`, `separate_failure_domain_confirmed` |
| independent_review | `engine_patch_maintenance_owned`, `external_reviewer`, `no_open_blocking_findings` |

With an OIDC issuer, administrator recovery also requires
`provider_outage_recovery_passed`. Independent review must name someone other
than the deployment operator. Evidence must concern the selected deployment,
not merely a source unit test, synthetic month or functional lab rehearsal.
Reviewers must examine the underlying test results and unresolved incidents.
Use the [independent security review handoff](INDEPENDENT-SECURITY-REVIEW.md)
to define source/artifact scope and required reviewer deliverables.
Do not change false observations to true simply to produce a passing report.

## Prepare immutable evidence and run checks

Install `pilot.py` and `deployment_preflight.py` together. Use absolute paths
for the manifest's readiness plan/report references. Their SHA-256 fields pin
the bytes of those files. The readiness reference itself is excluded from the
collector binding to avoid a circular hash. Generate the binding after choosing
all deployment subjects and collector settings:

```sh
python3 /opt/openwaf-pilot/deployment_preflight.py --plan /etc/openwaf-pilot/deployment.json --manifest /etc/openwaf-pilot/manifest.json --binding-only
```

Put that digest in each review's `deployment_sha256`. Reference supporting
files from the review, then reference each completed review from the plan using
`{"path":"relative-file.json","sha256":"actual-sha256"}`. References must stay
beneath their containing directory; links and traversal are rejected. Supported
attachments are JSON, Markdown, text and PDF, at most 4 MiB each and 32 MiB
across the bundle. Preserve restricted original evidence separately; use
sanitized summaries where needed. Do not include credentials or customer logs.
Known explicit lab/synthetic, failed or unqualified JSON summaries block their
corresponding review; arbitrary prose is not independently understood or verified.

Hash the completed plan into manifest readiness. A nonzero report hash can be
reserved during preparation; it is replaced with the actual report digest after
successful preflight. Neither readiness hash affects the binding above.

```sh
python3 /opt/openwaf-pilot/deployment_preflight.py --plan /etc/openwaf-pilot/deployment.json --manifest /etc/openwaf-pilot/manifest.json --out /var/lib/openwaf-pilot/preflight.json --live
```

The output path must be new. Exit 0 means entry-ready, 1 means valid input with
blocked gates, and 2 means invalid configuration/evidence. Without `--live`,
the report always stays blocked. Offline reviews must pass before any network
probe or token read. Then a supervised 45-second worker checks verified HTTPS,
the exact monitoring-only token, enforcing gateway, pinned policy revision and
complete enforcing application set, metrics, canary status/body digests and
optional issuer discovery. Requests ignore proxy environment variables and
reject redirects. Reports include safe reason codes, not URLs or raw responses.
No notification is sent by preflight.

Review records expire after 30 days. Entry-ready reports expire after one hour.
Pin the report SHA-256 in the manifest and run business `pilot.py start` as
specified in [PILOT.md](PILOT.md). Start rechecks review freshness, every pinned
file and current live health before database creation. A copied success flag
cannot replace those checks. Keep the plan, records, attachments and report
unchanged and readable by the collector throughout the window.

After start, each sample checks evidence integrity inside the bounded worker;
report/review age is not reapplied daily. Policy revision/application-set drift
fails health. A deployment, package, policy, evidence or manifest change needs
fresh qualification and a new window. Monitoring-token contents can rotate at
the same pinned path, provided its scope/owner restrictions still pass.

## Trust and assessment boundaries

Records are local operator attestations. Hashes detect changed inputs; they do
not authenticate the reviewer, prove a human received an alert, prove independent
hardware, or prevent a privileged owner from fabricating a bundle. Independent
review remains an actual human prerequisite, not a signed identity verified here.
The reference recovery drill now records local running-binary, policy and service
observations before and after restore; see [deployed service evidence](M4-DEPLOYMENT-HOST.md).
Package/server/policy hashes bind reviewed evidence; the live API does not
remotely attest the running binary. An unrecorded binary replacement preserving
the policy revision cannot be detected by these probes. Operators must control
changes and restart qualification when artifacts or deployment subjects change.

Schema-1 manifests may start only with `--lab-only`. Their assessment mode is
`lab_observation`; existing databases lacking an entry receipt are
`unverified_legacy`. Neither may become business-pilot evidence by waiting.
Schema-2 requires readiness and rejects `--lab-only`. Thirty days of healthy
samples and daily reviews may yield `business_pilot_ready_for_review` only for
a verified business window. `observation_ready_for_review` alone never closes M4.
This tool cannot establish that all traffic was safe or replace security review.

Next, complete selected-host stability/capacity, deployment-bound trust and
recovery custody, clean-destination recovery and independent review. Carry the
verified alert receipt and external observer evidence into the selected-deployment
reviews. The business pilot follows successful entry. Manual testing remains
deferred until overall readiness.
