# Jiro 2.0 product research and roadmap

Research dates 30 November to 1 December 2026. The public comparison covers the GitHub
landing pages and official documentation. The local Jiro baseline is
`7250561`, with candidate `195891d` on the Linux amd64 reference VM.
Documented capabilities and install paths are the basis of the comparison.
Comparative throughput and capacity require a separate benchmark.

## Product decision

Keep the Go gateway, Coraza and OWASP CRS, per-application policies, revision
history, scoped administration, durable event formats and tested recovery.
Change how Jiro is delivered and make reviewing policy changes the central
administration workflow. The initial audience is small infrastructure teams
that operate business apps and need to tune protections without disrupting
legitimate workflows.

The product promise is to install a protected app from a released Linux image,
explain a decision, preview a scoped change against representative workflows
and restore a known-good revision from the same console.

## Competitor and baseline assessment

| Area | BunkerWeb | Jiro and the 2.0 response |
| --- | --- | --- |
| Public presentation | Visual README, versioned documentation, examples, ecosystem links and visible OSS/PRO boundaries | The public README gives a source-build path and the public Releases page is empty. Local documentation exposes more qualified work but leads with implementation history. Lead with a working demo, quickstart and support matrix. Move detailed evidence to a versioned index. |
| Installation | All-in-one container, Compose, Linux packages and installer, setup wizard. Separate Docker autoconf, Swarm and Kubernetes paths | The tracked Jiro tree has a Windows developer launcher and a qualified Linux amd64 systemd tarball. It has no project-owned Dockerfile or Compose quickstart. Keep Linux as the supported deployment target and make Compose the default trial. |
| Platform breadth | NGINX with ModSecurity/CRS by default, an optional official Coraza plugin, automated ACME, bot features, reputation and deployment integrations | Jiro already uses Coraza/CRS with independent application policies, traffic budgets and upstream pools. Its certificate feature verifies and reloads files. Add detection of deployment misconfiguration, guided TLS and a small set of integrations. |
| Plugins | Official catalog, versioned packages, typed settings rendered in the UI, request-phase hooks and scheduled jobs | Jiro has scoped rules and export hooks. It needs an extension contract, a way to install verified packages and a way to disable or roll them back. |
| Policy operations | Multisite configuration, tuning, documented upgrades and a mature set of operator surfaces | Local Jiro has event drill-down, path rules, temporary IP blocks, advisory rate proposals, arrival replay, audit and rollback. Unify these and add candidate-rule replay over sanitized fixtures. |
| Evidence | Public release and support surfaces across multiple documented layouts | Jiro has maintainer-run qualification. The exact activated build passed 600 read-only requests at about one business request/sec and reconciled ten receipts. Selected-deployment sizing, independent review and the 30-day pilot remain open. |

[BunkerWeb repository](https://github.com/bunkerity/bunkerweb) ·
[Quickstart](https://docs.bunkerweb.io/latest/quickstart-guide/) ·
[Integrations](https://docs.bunkerweb.io/latest/integrations/) ·
[Features](https://docs.bunkerweb.io/latest/features/) ·
[Plugin catalog](https://docs.bunkerweb.io/latest/plugins/) ·
[Plugin implementation guidance](https://github.com/bunkerity/bunkerweb-plugins/blob/main/CLAUDE.md) ·
[Jiro public repository](https://github.com/sidimohammedbouabdallah22-eng/Jiro) ·
[Jiro Releases](https://github.com/sidimohammedbouabdallah22-eng/Jiro/releases) ·
[Jiro traffic and access evidence](TRAFFIC-AND-ACCESS.md) ·
[Activated build and workload](M4-ADMIN-CANDIDATE-REVIEW.md)

BunkerWeb includes Claude Code instructions. The maintainers published Docker
releases in 2022, before Claude Code's 2025 preview. The extent of AI authorship
is unknown. Evaluate release engineering, tests, maintainership and outside
installs. [Claude Code instructions](https://github.com/bunkerity/bunkerweb/blob/master/CLAUDE.md) ·
[2022 release announcement](https://github.com/bunkerity/bunkerweb/discussions/345) ·
[Anthropic announcement](https://www.anthropic.com/news/claude-3-7-sonnet)

BunkerWeb core publishes under AGPL-3.0 and Jiro publishes under Apache-2.0.
Use documented interfaces and independently written implementations. Review
license, redistribution terms and attribution for every included dependency,
extension and dataset. [BunkerWeb license](https://github.com/bunkerity/bunkerweb/blob/master/LICENSE.md) ·
[Jiro license](../LICENSE)

## Roadmap and acceptance gates

The Linux amd64 `2.0.0-preview.1` bundle passed the Compose startup, backup,
restore and restart checks without building from source. The version-change
drill used distinct binaries in a fresh Docker daemon on Ubuntu WSL2 and
retained events written before and after cutover when rolling back. The
[Compose guide](COMPOSE-QUICKSTART.md) records the operator procedure.
The archive passed again after extraction and its image SBOM was generated
with Syft. The manual release workflow has passed lint. Its first hosted
attestation and the independent installation gate below remain open.

The subsequent `2.0.0-preview.2` archive passed the same lifecycle checks
plus the operator route check. An upgrade using both extracted archives
and one state volume, followed by rollback to preview.1, preserved policy,
the bootstrap credential and both test events. The local archive SHA-256
is `51456f5e9d2707dde927211f1175b0dc50adb43b0ec23315c1afe97623cb4b38`.

The application dialog can now check a draft against the current deployment
before creation. A browser drill confirmed duplicate hostname rejection, a
successful check with no policy write, and routing after explicit activation.
`waf-admin check-route` checks the live path from an operator's machine.
The local qualification covered correct backend content, private CA and
hostname verification, and redirect handling. A full known-good browser
workflow still needs qualification.

The Linux amd64 package includes a Certbot deploy hook. Certbot 5.5.0 and
Pebble 2.10.3 completed two-name HTTP-01 issuance and a systemd-triggered
forced renewal with a new key in the isolated Ubuntu WSL2 lab. The live
gateway kept serving across 23 HTTPS probes and presented the renewed leaf
on fresh handshakes. The test verified the activation audit, read-only
service credentials, duplicate publication, mismatched-key rejection and
live rollback. The tested archive SHA-256 is
`641091ccde4335fefaf9dbe257043b1841689a4454e0fce9f599058a0abbbf67`.
Public CA issuance and production DNS remain deployment checks.
[Linux certificate operations](LINUX-OPERATIONS.md#automate-frontend-certificates-with-certbot)

The console shows frontend and management chain expiry and can ask the
configured Linux Certbot worker to check the frontend certificate. The
lab exercised both the current-certificate and live-renewal paths using
the packaged socket. The command remains limited to the configured lineage.

### 1. Deliver a complete install

Publish a versioned Linux amd64 OCI image and a Compose sandbox with a small
sample backend, persistent state, loopback-bound management and a generated
or file-backed credential. Run the image unprivileged and keep Docker socket
access outside the gateway. Keep the Linux systemd route for VM deployments.
Move native Windows into developer documentation. Qualify arm64 natively
before listing it as supported.

Rework the top of the public README around the demo, install, docs, security
reporting and contributing. Publish checksums or image digests, changelog,
SBOM and verifiable CI provenance. Describe upgrade, volume preservation,
uninstall and rollback in versioned web documentation. Retain the PDF as a
companion.

**Gate.** Two outside testers independently protect the sample app, find an
event and verify restart persistence from the public instructions. Aim for a
first protected request within ten minutes.
[GitHub artifact provenance guide](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations)

### 2. Make policy changes reviewable

Add an onboarding wizard for hostname, upstream reachability, TLS and a
known-good workflow. Flag HTTPS-to-HTTP canonical redirects, which a static
health probe can miss. Keep private CA and file-backed certificates available
and qualify one automated issuance and renewal path.

Connect event evidence to a scoped draft, policy diff, replay, explicit
approval, staged activation and rollback. Start with a local corpus of
sanitized fixtures and operator-selected workflows. Show changed decisions,
their rule or threshold, what was replayed and where coverage is missing.
Bind results to the engine, CRS digest, policy revisions and corpus. Existing
arrival replay models rate limits. The local `waf-admin policy-replay`
command now evaluates sanitized request and response fixtures using the
same inspection path as the gateway. The console can export an unsaved draft.
Eligible security events can seed an exact exception draft. The review dialog
shows the setting diff and checks attached replay report fingerprints against
the current policy, draft and engine. Named administrators can record an
approval, activate that exact staged draft separately and restore the previous
revision through policy history. Independent staging qualification remains
open. The owned Linux lab completed a seeded PrestaShop false-refusal
review, restart, activation and rollback with an authenticated Dolibarr
read as a cross-application control. [Business staging evidence](POLICY-REPLAY.md#dolibarr-and-prestashop-staging-result)

Consider
bounded shadow evaluation after further offline replay and resource checks.
[Offline policy replay guide](POLICY-REPLAY.md)

**Gate.** Two testers reproduce a legitimate blocked workflow in staging,
see the effect of a narrow draft change on independent fixtures, approve it
and restore the original revision. Publish replay coverage, false refusals
on the labeled cases and CPU/memory overhead. Keep activation operator-approved.
[Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https) ·
[open-appsec local learning configuration](https://docs.openappsec.io/getting-started/start-with-docker/configuration-using-local-policy-file-docker) ·
[AWS WAF staging and count mode](https://docs.aws.amazon.com/waf/latest/developerguide/web-acl-testing.html)

### 3. Ship two safe extension types

Start with signed first-party declarative policy packs. Validate typed
settings, app scope, rule ID ownership, compatible engine versions and
package provenance. Show dependencies and requested permissions in the UI.
Audit installation, activation, disable and rollback. Create one example
application pack with a sanitized regression corpus.

Signed policy packs verify Ed25519 signatures, application ID, engine,
CRS and rule overlap. Inventory is stored with each policy revision.
Install, same-signer upgrade, disable and re-enable use the existing
replay and staging workflow with a journal record bound to the draft.
Policy history restores the installed state and rules together. Gateway
tests cover restart, rollback and compatibility checks for binaries
that lack pack support. The first Linux package verified and replayed
the test-signed storefront pack with networking disabled.
[Policy pack guide](POLICY-PACKS.md)

The standalone collector now has a durable, bounded webhook outbox
with a separate destination credential. An outage and saturation drill
verified gateway responses, original event acknowledgements, and
delivery of pending notices after backup and restore.
[Notification operator guide](NOTIFICATIONS.md)

CrowdSec Local API is the first opt-in reputation source. It keeps
exact-IP decisions in a bounded background cache, records origin and
expiry, and stops annotating requests when the feed becomes stale.
Application scoping and observation-only behavior let operators evaluate
shared addresses before considering enforcement.
The packaged Linux gateway observed and removed a test decision from an
isolated CrowdSec 1.7.8 Local API. The Chromium drill verified the event
filter, provenance fields and stale status.
[Reputation operator guide](IP-REPUTATION.md)

Docker Compose label discovery is opt-in for one project. A local CLI
exports a filtered, time-limited snapshot for a named administrator to
review, replay, stage and activate. The gateway has no Docker daemon
access. New routes use explicitly loopback-published ports and start
in detection mode. The packaged Linux build discovered a running
Compose service, replayed the draft, served the new route only after
activation and removed it through rollback. Chromium verified the
import and approval workflow.
[Docker discovery operator guide](DOCKER-DISCOVERY.md)

**Gate.** Test fresh install, incompatible-version rejection, upgrade,
disable, rollback, queue saturation and failed-adapter recovery. Gateway
traffic must continue under adapter failure. Defer a general marketplace and
third-party in-process execution.
[Coraza plugins](https://www.coraza.io/plugins/) ·
[OWASP CRS documentation](https://coreruleset.org/docs/index.print) ·
[CrowdSec remediation API](https://docs.crowdsec.net/docs/local_api/bouncers/) ·
[Traefik Docker provider](https://doc.traefik.io/traefik/reference/install-configuration/providers/docker/)

### 4. Qualify the supported release

Verify the exact package on the supported Linux amd64 profiles. Cover fresh
install and restore, named administration and scoped access, upgrades and
rollbacks, event delivery, certificate renewal and rule updates. Measure
latency, CPU, memory, body sizes and per-app fairness under representative
peak workflows. Keep lab findings tied to the exact build and profile.

The local Linux amd64 Compose `2.0.0-preview.3` candidate passed clean
install, upgrade from `2.0.0-preview.2`, same-volume rollback and
recovery from a pre-upgrade checkpoint after a collector schema change.
The same image passed named administrator MFA, application-scoped
account and token access, authenticator recovery and clean restore.
The operational drill found GO-2026-6859 in the Go 1.27.3 toolchain.
`2.0.0-preview.4` replaces it with Go 1.27.4 and repeats certificate
renewal, rule compatibility, event delivery and state recovery on
the patched Linux image. The joint Dolibarr and PrestaShop runs now
measure capacity using that image's gateway and collector binaries.
The first profile retained all security events and exposed both a
storefront cold-start delay and legitimate upload refusals under
the earlier body-rate budget. The subsequent 192 KiB/s fixture
passed baseline, peak, and shared-source load with every upload
verified and all security events reconciled. A subsequent user-scale
screen passed the modeled 100 ERP and 50 storefront target, including
one shared address, and passed the 200/100 step. The 400/200 step
exceeded the CPU and responsiveness budgets and hit PrestaShop's
admission limit. The 100/50 HTTPS workload then passed a 30-minute
WSL2 run with authenticated browser, write and upload workflows.
The 300/150 HTTPS step passed for one minute with an independent
gateway CPU allocation and a narrow navigation-latency margin.
A 30-minute Compose rehearsal using the exact image passed the
100/50 target on the owned WSL host with independent gateway CPU.
Repeat on the intended Linux pilot host.
[Candidate evidence](JIRO-2.0-LINUX-CANDIDATE.md)
[Business capacity evidence](JIRO-2.0-BUSINESS-CAPACITY.md)
[Small-business scale evidence](JIRO-2.0-SMALL-BUSINESS-SCALE.md)
[HTTPS endurance evidence](JIRO-2.0-HTTPS-ENDURANCE.md)
[Compose rehearsal evidence](JIRO-2.0-COMPOSE-BUSINESS-REHEARSAL.md)

The independent review covers the connector, policy transforms, extension
permissions, identity and recovery. A supported release requires resolution
of blocking findings and the deployment-bound pilot. A tagged development
preview can precede those gates. [Current M4 review](M4-ADMIN-CANDIDATE-REVIEW.md)

For a fair competitor measurement, use equivalent Linux hosts, the same
application versions and network path, comparable inspection settings and
separate runs for each engine. Record time to first protected request, time
to diagnose a known false refusal, peak and sustained latency, memory,
accepted upload sizes, restart recovery and event export completeness. Keep
all failed runs and distinguish baseline overhead from peak capacity. Use
the results to choose a low-resource deployment profile before recommending
any VPS size.

## Scope choices

The first implementation slice is the Linux image, Compose demo and clean-host
smoke test. The two prospective testers can verify onboarding independently.
Policy review and the first two extension types are the 2.0 product priorities.
Kubernetes, multi-node enforcement, bot challenges, app-facing SSO, upload
scanning and OpenAPI packs belong on a demand-driven backlog. An optional
local incident-summary assistant can later use redacted metadata and link its
claims to source events. The gateway and its policy workflow require no model.
