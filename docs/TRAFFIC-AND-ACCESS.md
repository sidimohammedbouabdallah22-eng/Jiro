# Traffic controls and local access

This increment adds bounded local rate controls, application admission shares and deployment-wide administrator, operator and viewer accounts. Schema-1 installations retain their existing traffic behavior. Configure and save exact hostnames to migrate to schema 2 before setting traffic controls. [Application migration](APPLICATIONS.md)

## Rate controls

Select an application and open **Security policy**. Set the application and client requests-per-second and burst fields. Each rate/burst pair is either both zero or both positive. Zero disables that rate. Positive rates and bursts are bounded to 100,000, and a burst can contain at most ten minutes of its configured rate.

The implementation uses token buckets. Each admitted request consumes one application token and one client token when those controls are enabled. Rejected admissions consume neither. Rate decisions happen before body reading, Coraza transaction creation and backend forwarding. They apply in enforcing, detection and disabled inspection modes.

Client keys use the same canonical IP chosen for Coraza and backend identity by the trusted-proxy profile. Untrusted XFF cannot select a different rate bucket. NAT users share an IP bucket. This profile provides IP-based controls. Username, authenticated application identity, subnet and API-key based limits remain later work.

Each application retains at most 1,024 client entries when client rate or concurrency controls are enabled. Entries are retired after ten idle minutes, with a bounded scan of up to sixteen old entries per new client. Active entries remain until their admitted requests release them. A full table refuses an untracked client with 429 and Retry-After 600. It retains current clients' buckets, preserving their consumed credit under address churn.

429 responses identify rate or client-tracking capacity rejection. 503 identifies process, application-share or client-concurrency admission rejection. Both include an integer Retry-After. Rate and admission decisions are local to one process. A restart restores burst credit. Ordinary policy saves preserve credit, and a rate change settles existing credit at the activation boundary before using the new rate. Explicit disabling/re-enabling, application removal/recreation and restored checkpoints are administrative state changes.

429 and Retry-After follow the HTTP rate-rejection semantics. [HTTP 429](https://www.rfc-editor.org/rfc/rfc6585.html#section-4)

## Path access rules

Open **Application** and select the application you want to configure. Then
open **Rules & exceptions → Path access rules**. Choose **Add path rule** and
enter a unique rule ID, the external path, its match type, the HTTP method
and the action. Use `*` for all methods. The optional source CIDR restricts
the rule to clients in an IPv4 or IPv6 network. Leave it blank for any source.
Use **Move up** and **Move down** to set priority, then **Validate policy** and
**Save & apply** with a change reason.

Jiro checks rules in order after admission and before inspecting or forwarding
the request. The first matching rule decides this layer. Unmatched requests
continue through the active inspection policy. **Deny and log** returns HTTP
403 without contacting the upstream, including in detection mode and when
Coraza inspection is disabled. **Allow and log** continues through the active
inspection policy. A normal result appears under **Path allowed**. An
inspection block, detection, or gateway error keeps its outcome and displays
the path rule in event details.

An exact match is case-sensitive and distinguishes a trailing slash. A prefix
matches the path itself and its slash-delimited descendants. For example, a
prefix of `/admin` covers `/admin/` and `/admin/reports`. Use `/` as the root
prefix. Rule paths use ASCII letters, numbers, slash, underscore, period,
tilde and hyphen. With any path rule present, Jiro returns HTTP 400 for paths
it considers ambiguous, including alternate encodings preserved as
`RawPath`, repeated slashes and dot segments. This applies to the selected
application. Check real URLs and backend rewrites before rollout. Configure
equivalent public aliases where the backend recognizes them, and keep
authorization enabled in the application.

To restrict `/admin` to a VPN network, put an **Allow and log** prefix rule
with your VPN source CIDR first. Follow it with a **Deny and log** prefix rule
for the same path and any source. Source rules use the verified effective
client IP from the existing proxy-trust configuration. Requests without a
verified IP do not match CIDR rules. Behind a proxy, confirm the IP shown in
**Security events** before relying on a source-based allow. An exact rule can
guard one endpoint if its descendants need a different policy. Each application
supports up to 32 rules. Policy history can restore the earlier ordered list
as a new revision.

### Dolibarr and PrestaShop rehearsal

On 30 November 2026, candidate `c5156f6` passed 18 read-only scenarios through
Jiro on the isolated Dolibarr and PrestaShop recovery copies. Dolibarr used
prefix rules on its invoice API. An approved client with an API key could
read the invoice list and an individual invoice. The same client without a
key reached Dolibarr, which returned HTTP 401. Jiro returned HTTP 403 to the
unapproved client before forwarding either invoice request.

PrestaShop used exact rules on storefront search. The approved client could
search with GET. Jiro denied HEAD from that client and GET from the unapproved
client, including a request with an untrusted forwarded address. The storefront
home page and the same search path on the Dolibarr hostname kept their
baseline results. The two client addresses were distinct loopback aliases.

Nine durable events matched the observed responses and request IDs. They
recorded the rule, client, method, application, revision and whether Jiro
contacted the upstream. Validation left revision 1 active. Applying both rulesets
created revision 2. Rollback restored the original configuration as revision 3,
and the invoice detail and storefront search passed again from the previously
denied client. The audit trail recorded application and rollback of the policy.
Both recovery copies stopped cleanly. This rehearsal covered representative
read-only routes on the local copies.

## Temporary client blocks

In **Security events**, open a retained rule match or path denial that has a
verified client IP. A deployment administrator can enter a reason, choose
1–30 minutes, and confirm the shared-IP impact. Jiro accepts events from the
active policy revision that are less than one hour old. Each application can
hold up to 32 active blocks. An existing block must expire or be released
before creating another for the same client and application.

A block matches one effective client address on one application. Everyone
sharing that address, such as users behind the same office NAT, can receive
HTTP 403 on that application. Clients on other addresses and other applications
keep their own access decisions. Existing admission limits may refuse requests
first. Requests that reach an active block stop before inspection and forwarding.
Use application authentication and path rules when the goal is to distinguish
users, methods, or paths.

Open **Temporary client blocks** on the Security events page to review the
application, IP, expiry and triggering event ID, or release an entry with a
reason. A blocked event links its block ID and triggering event ID in the
details. The administration audit records creation and release. Blocks clear at
expiry, on any successful policy activation (including rollback), or on restart.
The resulting security events and audit records follow their normal retention.

### Shared-IP expiry and release rehearsal

On 30 November 2026, candidate `df28df6` passed on the isolated Dolibarr and
PrestaShop recovery copies. A path denial on each application supplied the
durable trigger. Two simulated clients with distinct cookies shared one
loopback IP. When that IP was blocked, the Dolibarr invoice list or the
PrestaShop storefront returned HTTP 403 before forwarding. A different IP
still reached the blocked application, and a block on one hostname did not
affect requests to the other.

One-minute blocks expired without a policy change. The first successful
response after expiry completed within 0.22 seconds on Dolibarr and 0.64
seconds on PrestaShop. Both applications also served the two simulated clients
immediately after manual release of separate five-minute blocks. Eight
durable rejection events matched their block and trigger IDs. The audit
journal recorded four creations and two releases. The original policy was
restored as revision 3, both business routes passed again, and both copies
shut down cleanly.

## Traffic observation

Open **Application**, select an application and look under **Traffic
observation**. Attempted requests reached Jiro and matched that application's
route. Admitted requests passed admission and continued to inspection or
forwarding. Inspection can still block an admitted request, and an upstream
can still reject it. Unrouted requests and connections that fail before this
stage are outside the application counts.

The panel separates rate, capacity and client-tracking refusals and shows the
active inspection mode and rate settings. While a request is waiting for
admission, it appears only in attempts. Its eventual outcome goes into the
interval in which it arrived. Capacity counts include admission cancellation
and timeouts.

The in-memory sample keeps up to 60 one-second intervals, 60 one-minute
intervals and 24 one-hour intervals per application. The current interval can
be partial. A restart or an activated policy revision begins a fresh sample.
Validation alone does not reset it. The panel reports when the sample started.
The collector stores counts only. It needs no request payloads, source-IP
history or disk writes.

The 144 counter slots occupy about 7 KiB per application. A single-threaded
Windows amd64 microbenchmark measured 36–41 ns for the paired attempt and
outcome counter updates, with zero heap allocations in the update path.

Open **Demand and bursts** to compare attempted and admitted request counts
per second, minute and hour. Mean, P95 and peak use completed intervals,
including quiet ones. Busy P95 uses completed intervals with attempted traffic,
including intervals where admission refused every attempt. The burst shows the
five consecutive complete seconds with the most attempts in the retained
one-second series, with admissions for those same five seconds.

The initial coverage check requires 30 completed minutes, traffic in at least
10 of those minutes and 100 attempts in the retained completed-minute series.
These thresholds flag early or sparse samples. Admission refusals since the
observation began flag traffic already shaped by the active policy. A sample
can meet its coverage minimum while missing business peaks or sharing a client
IP through NAT. Busy periods, client coverage and backend headroom still need
qualification before proposing limits.

Open **Busiest clients and routes** to see the ten largest retained groups per
application. Jiro counts direct peers and addresses resolved through trusted
forwarding. Missing or invalid forwarding from a trusted peer and unrecognized
peer addresses have separate totals. Those attempts still count toward the
application's demand and admission totals.

With at least 20 attributable attempts, the panel flags an IP whose retained
count accounts for at least half of them. This can identify traffic potentially
shared by office NAT, a proxy or one busy client. Confirmation needs independent
network or application information.

Route groups use the method and decoded path. The root path and exact paths
named in the policy's scoped exceptions or body reservation can display their
names. Other paths use a keyed identifier that expires with the observation.
Paths longer than 512 bytes stay in the application totals. The grouping
captures no query values, headers or bodies. Dynamic paths can form separate
groups until the operator defines a grouping policy.

Each application retains at most 64 client groups and 64 route groups in
memory. When a table fills, the group counts become lower bounds that favor
frequently observed keys. Percentages use all attributable or groupable
attempts, including keys omitted from the display. Like the request counters,
the groups reset on policy activation or restart. A Windows amd64 hot-path
microbenchmark measured approximately 0.39 microseconds per request to update
the counters, client group and opaque route group together, with zero heap
allocations after the groups were established.

Authorized console sessions can read the same counters and series via
`GET /api/v1/traffic-observation?application=<id>`, subject to application
assignments. The readings show what reached this deployment and how its current
controls treated that traffic. Capacity testing and recommendations are separate
steps.

## Advisory application limits

Under **Traffic observation**, open **Calculate application limit**. Enter a
sustained rate and a burst ceiling from a capacity test that represents the
same application, deployment, inspection policy and workload mix. Enter
ceilings that already reserve operating headroom. Verify the burst budget with
the sustained workload running and keep the capacity evidence for review.

Jiro takes the busiest complete minute, converts its attempts to requests per
second, adds 20% and rounds up. It estimates the extra request credits needed
across spans of complete seconds at that rate and adds 20% to those credits,
rounded up. Counts in adjacent seconds can fall on either side of the same
boundary, so the burst estimate credits only refill time guaranteed between
the two buckets.

The calculator uses the observation's initial coverage check and at least
30 complete seconds with recent traffic. It withholds the proposal when
admission controls refused requests during the sample, the demand exceeds
either supplied ceiling, or the burst exceeds the policy budget. It binds the
result to the observation start and active revision so a restart or policy
activation requires new input. The supplied ceilings rely on the operator's
capacity evidence. The calculator compares against the active application
limits and makes no policy change. Shadow testing with representative traffic
is a separate step before activation.

The same calculation is available to authorized console sessions via
`GET /api/v1/traffic-proposal` with `application`, `policy_revision`,
`started_at`, `sustained_rps`, `burst` and `representative=true`. Use the
revision and start time from the observation API.

### Advisory client limits

Select **Estimate a client limit** to use this application's lab capture as
calibration. The calculator needs an application candidate, at least 100
attributed arrivals across five active minutes, and a trace spanning five
minutes to 24 hours. Enable trace capture on the isolated instance before
collecting evidence. A dropped timestamp, even one unattributed arrival, or
an incomplete capture can withhold the client proposal while preserving the
application candidate.

The client rate uses the busiest rolling minute for any effective IP. The
burst estimate uses the exact arrival spacing at that rate. Jiro adds 20%
headroom to each figure. When one IP accounts for at least half the captured
traffic, review attribution and confirm the trace includes peak shared-IP
workloads. A single effective IP can cover many legitimate users. Jiro
withholds advice if the required client pair would exceed the application
pair, provides the same ceiling, or refuses requests in combined calibration.

A candidate fills the client fields in **Shadow replay**. Use a separate trace
to check false refusals before considering a policy change. For the API, add
`client=true` to request advice and `shared_ip_reviewed=true` after confirming
the shared-IP coverage. The proposals remain advisory.

## Shadow replay of request limits

After calculating a candidate, use **Shadow replay** in the same dialog. Upload
a JSON array of arrival offsets from a separate run of representative
workflows. Use integer nanoseconds from the first arrival, in arrival order.
Equal timestamps are allowed. For example, `[0, 0, 500000000]` represents two
arrivals together and one half a second later. The trace can contain up to
8,000 timestamps, span up to 24 hours and fit within 192 KiB. Keep workflow
labels separately if you want to match results to individual business actions.

The replay starts each policy's buckets full and uses Jiro's live request
admission logic with independent state for each policy. The console shows
refusals under the current limit and the candidate, and how many decisions
changed. The download includes every refused row number, starting at 1. The
result covers the submitted trace. A zero-refusal replay only describes that
trace.

Upload a JSON object containing `offsets_ns` and its parallel
`client_aliases` array to replay both buckets. Each alias represents one
effective client IP. Users sharing an office NAT can share the same alias and
consume the same credits. Enter a candidate client rate and burst to compare
against the active pair, or leave both fields blank to carry the current client
limit forward. Explicit zeroes model a disabled client limit. The replay
reports refusal rows for the application bucket, client bucket, both, or
client tracking capacity. It also lists the most affected aliases. Body
budgets, concurrency, inspection and backend behavior remain separate tests.

Operators and administrators can call `POST /api/v1/traffic-replay?application=<id>`
within their application permissions. Send `policy_revision`, `started_at`,
`candidate` with `per_second` and `burst`, `separate_sample: true`, and
`offsets_ns`. Use the observation revision and start time from the proposal.
For combined replay, also send `client_aliases` and optionally
`candidate_client` with `per_second` and `burst`. Trace rows with zero or
missing client attribution are eligible for application-only replay.
Reopening the calculator after an observation reset requires current evidence.
Jiro records the administration action and result status in its audit trail.
The trace stays in memory for the calculation. Replay sends no application
requests and changes no policy or live buckets.

### Review, apply and roll back

**Review and apply** shows the active and replayed rate and burst pairs, the
source revision and the number of refusals. Review any newly refused rows
before entering an approval reason and confirming activation. When a client
limit is active, use an attributed trace so the review covers both buckets.

Jiro signs the replay receipt in memory. It binds approval to the current
account, application, policy revision, observation and exact replayed values.
Changing the policy or restarting Jiro requires a fresh replay. Approved
changes run through normal policy validation and commit as a new revision.
Only the reviewed request limit fields change. Policy history records the
actor, reason, replay digest and refusal counts, and the audit trail records
the approval operation. Downloaded replay reports omit the receipt.

To roll back immediately, compare the previous revision in **Policy history**
and select **Restore as new revision** with a rollback reason. Check for later
edits before restoring an older deployment-wide revision. Application-scoped
operators can approve within their assignments. Restoring a deployment-wide
revision requires deployment-wide access.

### Capture arrival timestamps in a lab

Set `OPENWAF_TRAFFIC_TRACE_ROWS` to a number from 1 to 8,000 when starting an
isolated Jiro instance. The default of 0 disables capture. The first requests
routed to each application are timestamped at the gateway's admission entry,
before waiting, inspection and forwarding. Capture keeps offsets in memory
and assigns numeric aliases within the observation using the effective client
identity. The trace excludes request paths, raw client addresses and payloads.
Alias zero indicates incomplete attribution. A policy activation or restart
starts a fresh trace with independent aliases.

Operators and administrators can read
`GET /api/v1/traffic-trace?application=<id>` within their application
assignments. Capture the response's revision, start time and `captured` count
after warm-up completes. Run the independent workflows, wait for outstanding
requests to finish, and retrieve the same endpoint with `after=<captured>`.
Check that revision and start time match, `dropped` is zero and the number of
offsets equals the number of requests sent. Save the response as the combined
replay file, or save only `offsets_ns` for application-only replay. A full
capture increments `dropped` and preserves the recorded prefix.

On 29 November 2026, the isolated business replicas each recorded 48 arrivals
over 12.75 seconds with zero dropped timestamps. Dolibarr served navigation
and authenticated invoice-list reads. PrestaShop served navigation and
storefront searches. At 1 request/sec with burst 1, replay refused 40 of 48
attempts per app. At 4 requests/sec with burst 4, replay refused zero. These
are functional checks of capture and replay. Capacity qualification requires
longer runs and broader business workflows.

A second run used one effective client IP per app to model a shared office
address. Each app captured all 48 requests. With the application pair fixed
at 4 requests/sec and burst 4, the client pair 2/2 refused 24 requests per app.
Every refusal came from the client bucket. The client pair 4/4 refused zero
on these traces.

### Independent business replay qualification

The 29 November 2026 run used isolated Dolibarr and PrestaShop recovery copies
with enforcing inspection. One of three effective client IPs represented
roughly two-thirds of calibration and validation traffic. The workload
included ERP navigation, authenticated invoice reads, exact attachment
upload/download checks, storefront navigation and search.

| Phase | Duration | Dolibarr arrivals | PrestaShop arrivals | Attachment round trips |
| --- | ---: | ---: | ---: | ---: |
| Capacity screen | 5 min | 1,502 | 1,500 | 2 |
| Calibration | 30 min 30 s | 3,667 | 3,660 | 7 |
| Independent validation | 5 min | 602 | 600 | 2 |

Capture recorded zero dropped timestamps. The capacity screen averaged about
5 requests/sec per app with 11 and 10 arrivals in the respective peak
one-second windows. The advisory inputs reserved headroom at 4 requests/sec
and burst 8. Both apps produced an application limit of 3 requests/sec with
burst 8 and a client limit of 2 requests/sec with burst 5. Combined replay
refused zero of 1,202 validation attempts. The trial settings stayed advisory.

The original harness failed attachment cleanup because CRS method policy
blocked its DELETE requests. On 30 November the recovery used the private
loopback ERP listener for the owned copy. It verified the contents of all
11 run-owned files before deletion and confirmed HTTP 404 afterward. Both
replica runs stopped cleanly. The original failure and the recovery results
are preserved separately. These results apply to the tested profile.
Production capacity and broader business workflows remain open.

### Live approval and rollback rehearsal

On 30 November 2026 the isolated replicas replayed the independent business
traces before approving the qualified limits. Dolibarr received revision 2.
Jiro refused the original PrestaShop receipt after that change. A fresh replay
allowed PrestaShop approval as revision 3. Policy history and the audit trail
recorded both approvals and the stale-receipt refusal.

In each two-minute baseline, enforcement and post-rollback window, Dolibarr
served 242 requests and PrestaShop served 240. All six Dolibarr attachment
round trips matched byte-for-byte, and each window captured every arrival.
In a separate eight-request shared-IP probe, each app admitted five requests
and returned three HTTP 429s under the reviewed limits. Durable events
accounted for those refusals at the client bucket. After restoring revision 1
as revision 4, each probe admitted all eight requests. The restored
configuration matched the baseline apart from the revision number.

The first attempt stopped after rollback because the harness expected an HTTP
status on audit intent records. The corrected assertion checks the completed
outcome record. The full repeat passed and verified removal of all six test
attachments before shutting down the replica. The live deployment stayed
outside this rehearsal.

## Linux amd64 candidate upgrade and rollback

On 30 November 2026, the archive built from `195891d` passed an isolated
Ubuntu WSL2 systemd rehearsal on the retained Dolibarr and PrestaShop recovery
copies. The archive SHA-256 was
`22e1d8430e86f7fcf757b686ce5ddeb2150085a7611c7b4408b2e038b1c5c390`.
The running candidate server SHA-256 was
`6931abf12bce2ccc4aeaecc68a869ccaafabdb603a3de44b423dde6be307b226`.
The prior binary came from the retained M4 retention-index package
(`29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9`).

Both staged installers preserved their executable hashes and refused a second
install into the same destination. The offline upgrade check preserved the
policy, history, one named administrator, one durable event and the eight
existing audit records. The exact candidate then started under the staged
systemd unit with that state. Dolibarr invoice listing and PrestaShop catalog
search returned HTTP 200 before upgrade, after upgrade and after restore of
the prior executable and its checkpoint. Each workflow verified response
content over TLS with the expected hostname.

The candidate enforced a PrestaShop path rule and a temporary client block.
The durable events confirmed both denials took place before forwarding.
Dolibarr remained reachable from the same IP, and manual release restored
storefront access. The previous executable refused a checkpoint containing the
new path-rule field. Restoring the pre-upgrade checkpoint into a separate
directory allowed the previous executable to resume. The restored state
preserved the original event digest and journal prefix. Certificate activation
and service lifecycle added four expected audit records.

The rehearsal used loopback listeners, a disposable certificate and verified
business recovery copies. It restored the storefront fixture's original SSL
settings and stopped the service and both backends. Earlier failed attempts
identified fixture certificate settings, the storefront's HTTP canonical
configuration, the initial named-administrator requirement, restored-directory
traversal permissions and the expected append-only audit behavior. The archive
was identical across the attempts. This evidence applies to the Linux amd64
archive and staged WSL2 topology.

## Admission shares

A schema-2 deployment with N applications allocates each application up to floor(process concurrency / N) concurrent requests and floor(process buffer budget / N) bytes of connector buffer reservations. The process must have at least one concurrency slot per application. The **application concurrent requests** setting can lower that application's slot ceiling. **Client concurrent requests** limits simultaneous admitted requests from one validated client IP. Zero uses the application ceiling without an additional client limit.

The default process allows 64 concurrent inspections with a 256 MiB body-buffer reservation budget. With two applications each receives at most 32 slots and 128 MiB. With eight applications each receives at most eight slots and 32 MiB. Existing body/response copy accounting determines the reservation required for each request. A body that fits its configured request limit can still exceed the application's available buffer share and receive 503. The console displays current shares.

These are fixed shares. An application does not borrow another application's idle share, and requests are refused immediately when their admission ceiling is exhausted. Existing requests retain their original reservation until completion when policies or application counts change. Removed application state is freed when its last in-flight request completes. The TCP connection budget, CPU, storage and administration remain process-wide. Connection-flood isolation and multi-node fairness require additional deployment controls and qualification.

Traffic controls are an optional `traffic_controls` object on each schema-2 application. Its fields are `requests_per_second`, `burst`, `client_requests_per_second`, `client_burst`, `max_concurrent` and `max_client_concurrent`. Rate fields participate in complete-policy validation, atomic activation, history and rollback. Candidate checks include traffic-control requirements throughout committed history, even after a legacy-policy rollback.

## Events and monitoring

Rate rejections use action `rate_limited`, status 429, application ID, policy revision and validated client identity. Repeated rejections use counted summaries. Rejection storage has 61 regular application/revision/action buckets and three reserved overflow buckets for routing, capacity and rate rejection, for a maximum of 64 active summary buckets. Combined metadata uses `*` or revision/status 0 as appropriate. Occurrence counts remain explicit.

Open a rate-limited event to see **Rate-limit causes** and the number of
occurrences for each cause. The breakdown distinguishes application requests,
client requests, client body bytes and client tracking capacity. For example,
`application_requests+client_requests: 3` means three requests were refused
when both request buckets lacked credit on the same attempt. Separate counts
for `application_requests` and `client_requests` describe separate refusals.
The client-body cause covers the overall body-byte bucket and either configured
body lane. A client-tracking capacity refusal occurs before the buckets are
evaluated. An older record may have a reason without the breakdown.

The optional JSON field `rate_limit_breakdown` carries the same counts. Each
refusal contributes to exactly one combination. This field is part of the
existing bounded event summary. HTTP status, response text and Retry-After
retain their existing behavior.

`openwaf_rate_limited_requests_total`, `openwaf_fairness_rejections_total` and `openwaf_tracked_rate_clients` expose fixed-name metrics. The status summary adds `rate_limited_requests`. Resource status exposes rate/share rejections and the maximum client entries per application. These counters and bucket state reset on restart. Retained security events and outbox accounting are durable within their storage bounds.

## Local accounts and roles

Use the existing administrator token to sign in, then open **Accounts & access**. Create the first enabled administrator before adding operators or viewers. Usernames contain 1–64 lowercase ASCII letters, digits, underscores, dots or hyphens, beginning with a letter or digit. Passwords are 15–256 UTF-8 bytes and preserve spaces. The store supports 32 named accounts including disabled accounts. Usernames are stable. Administrators enable/disable accounts and reset passwords through the same form. Account deletion remains later lifecycle work.

| Capability | Administrator | Operator | Viewer |
|---|---|---|---|
| Read configuration, policy history, events, audit, health and metrics | Yes | Yes | Yes |
| Create/remove applications, edit/validate policies and traffic controls, restore policy revisions | Yes | Yes | No |
| Reload certificate files | Yes | No | No |
| List accounts, create accounts, change roles, disable/enable users, reset others' passwords | Yes | No | No |
| Change own password and sign out | Yes | Yes | Yes |

Roles are deployment-wide by default. Explicit assignments restrict operators, viewers and automation tokens to selected applications, with filtered configuration/event reads and server-merged policy changes. [Assignment and MFA enforcement contract](M3-AUTHORIZATION.md) Unspecified non-administrator API capabilities are denied. Enforcement is on the server, including the alternate PUT configuration entry point. Viewer controls are disabled in the console. Policy-authoring operators can change upstream routing and inspection settings for every application.

Choose **Local account** on the sign-in screen to use a username and password. Sessions use random tokens, eight-hour absolute expiry, HttpOnly/SameSite cookies and a 100-session cap. Each authenticated request checks the current account version and enabled state. Updating an existing account revokes its previous sessions. Self-service password change signs the user out. Requests already authorized can complete during an account change. Sessions are discarded on service restart.

Password verifiers use Go's standard-library PBKDF2-HMAC-SHA256, 600,000 iterations and a separate random 32-byte salt per account. These password-derivation parameters apply to credential formats 1, 2 and 3. This uses the documented OWASP PBKDF2 work factor. Password verification and password-setting operations share two execution slots. Unknown and disabled usernames receive the same derivation work. Credential failure limits use independent account and socket-peer buckets, with a higher process-wide backstop. [OWASP password storage](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [Go PBKDF2](https://pkg.go.dev/crypto/pbkdf2)

Credential guessing through self-service password change shares the named account's sign-in failure window. Ten failed checks for that account return 429 until its bucket expires. Independent socket-peer and process ceilings are 60 and 300 failures per minute window. A valid bootstrap login bypasses failure ceilings only after constant-time secret verification; durable audit admission still applies. Users sharing a tunnel share the source backstop, not one ten-failure global lockout. Already authenticated read/policy requests retain their normal role behavior. [Limits and audit-capacity evidence](M4-ADMIN-AVAILABILITY.md)

The bootstrap token remains a full-administrator credential for existing automation and recovery. Its bearer requests and token-based sessions retain full authority after accounts are enabled. Keep its file/environment source separately restricted. Rotate it through the existing server credential procedure. Scoped expiring automation credentials and opt-in authenticator MFA are implemented, including bootstrap-only authenticator recovery. Deployment-wide MFA enforcement and application assignments are implemented. OIDC federation and passkeys are implemented. [Credential and MFA contract](M3-AUTHENTICATION.md)

## Durability and recovery

Accounts live beside the policy in `policy.json.accounts.json`, using a separate format and revision with a 64 KiB encoded-file limit. Writes use a private temporary file, sync and atomic replacement. Linux also syncs the parent directory and refuses named authentication after an uncertain publication result until restart. Account commits serialize with policy activation and shutdown, preserving ownership of the policy-file lease through the write. Stale revisions, invalid roles, duplicate usernames, malformed account files and disabling/demoting the last enabled administrator are refused. Out-of-band changes are refused on the next account save. Password hashes and salts are omitted from management responses and audit records. Account records retain their last change actor and reason. Durable audit intents gate account activation and self-service password changes.

Policy rollback preserves the current account store. Backup, verification, restore and candidate rehearsal include an existing account file automatically, including policy-only recovery sets. A candidate must advertise local account support when accounts are present and explicit credential schema 2 support after automation credentials or MFA have been enabled. Rehearsal preserves their file hash, revision and count. An older binary without account or traffic-control support is refused for affected state. Preserve a checkpoint from before enabling those features for an older executable.

A full checkpoint restore also restores that checkpoint's account settings and password verifiers. Reconcile subsequent revocations and password changes after recovery. Backups containing verifiers require protected storage. Existing bootstrap credential sources, deployment environment and TLS secrets follow the separate recovery coverage documented for those files. [Recovery procedure](BACKUP-RESTORE-UPGRADES.md)

The authenticated API adds `GET /api/v1/me`, administrator-only `GET /api/v1/accounts`, administrator-only `POST /api/v1/accounts`, and `POST /api/v1/me/password`. Account saves require `revision`, `username`, `role`, `disabled`, `password` and `reason`. An empty password retains an existing password. Password changes require `current_password` and `password`. All use the existing JSON/origin/audit gates.
