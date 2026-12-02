# CrowdSec IP reputation observation

Jiro can read CrowdSec Local API decisions for explicitly selected applications.
A match adds context to security events and counts toward a separate reputation
metric. Coraza, rate and access settings continue to decide how requests are
handled. A reputation match can represent unrelated activity or a shared
address, so use it as one signal during triage.

CrowdSec was selected for this preview because its Local API provides decision
IDs, origin, expiry and removals. Stream polling keeps request processing
independent of the feed. Spamhaus DROP uses network prefixes and is a
different fit from the exact-IP decisions used in this preview.
[CrowdSec Local API](https://docs.crowdsec.net/docs/local_api/bouncers/) · [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/)

## Enable it for one application

1. Use a CrowdSec Local API that you operate or trust. Create a **dedicated**
   API key for each Jiro process using `sudo cscli bouncers add jiro-gateway-1`.
   Save the key directly into a restricted file. The key and its polling
   cursor belong to one running Jiro process.
2. In Jiro's **Application** view, find the exact application ID. Use a
   non-critical application for the first rollout.
3. Set the Local API base URL, key file and application ID. A same-host
   deployment can use explicit loopback HTTP. A remote API requires HTTPS
   with a certificate trusted by Jiro's host or container. Supply the API base
   URL, leaving out the `/v1/decisions/stream` path and query string.
4. Restart Jiro during a maintenance window. Open **System → IP reputation**
   and wait for **Current**. Check the **Reputation observed** filter in
   **Security events**, then open a matching event for its source, decision
   origin, ID and expiry.

For a Linux systemd installation, save the dedicated key to
`/etc/openwaf/crowdsec-key`, owned by root with mode `0600`. Add this
drop-in with `sudo systemctl edit openwaf`. Replace the example port and
application ID with your deployment values.

```ini
[Service]
LoadCredential=crowdsec-key:/etc/openwaf/crowdsec-key
Environment=OPENWAF_CROWDSEC_LAPI=http://127.0.0.1:8080
Environment=OPENWAF_CROWDSEC_KEY_FILE=%d/crowdsec-key
Environment=OPENWAF_CROWDSEC_APPLICATIONS=storefront
```

For Compose, set the same three environment variables. Give only the Jiro
container access to the key file via a secret mount and set the key file
variable to that path. When Jiro and LAPI use separate container IPs, use HTTPS.
Direct binary launches can instead use `-crowdsec-lapi`,
`-crowdsec-key-file` and `-crowdsec-applications`.

Allow an application by its ID explicitly. Separate multiple IDs with commas.
Jiro uses the verified client address. Configure and test trusted proxies
before interpreting evidence from deployments behind a CDN or load balancer.
[Trusted proxies](TRUSTED-PROXIES.md)

## Read the evidence

- **Reputation observed** is an otherwise passing request that matched a
  cached exact-IP decision. Its HTTP response still comes from the normal
  gateway and upstream path.
- Existing security events retain their action and reason. When a fresh
  decision matched, their detail also shows the reputation context.
- The global match counter covers admitted requests in selected applications.
  Ordinary passing requests use a shared sample budget of two new events per
  second with an initial burst of four. The suppressed-samples counter shows
  how many would have exceeded that limit. These counters reset on restart.
- The first version observes CrowdSec `ban` decisions scoped to an individual
  IPv4 or IPv6 address. CIDR ranges, CAPTCHA and other remediation actions are
  ignored. When multiple decisions match the same address, the one with the
  latest expiry supplies the event context.

## Expiry, missed polls and rollback

Jiro holds the cache in memory and starts with a full sync. It requests deltas
on subsequent polls, performs a new full sync after a failed poll, and
periodically refreshes the full snapshot. A failed or invalid response leaves
the last complete snapshot in place. The worker accepts at most 8 MiB per
response, 20,000 entries per poll and 20,000 active decisions.

Decisions expire locally even if the feed stops answering. By default Jiro
polls every 30 seconds and stops using the entire cache once its last success
is two minutes old. Status shows **Retrying** after a failed poll and **Stale**
after the freshness window. Gateway readiness stays active and request
inspection continues. Use the `openwaf_reputation_fresh`,
`openwaf_reputation_sync_failures_total` and
`openwaf_reputation_matches_total` metrics to monitor the integration.

A direct launch can tune `-crowdsec-poll` from 1 second to 5 minutes and
`-crowdsec-max-age` from twice the poll interval up to 30 minutes.
For unusually large decision sets, narrow the decisions made available to
the Local API or leave the integration disabled. Every poll requests a bulk
update and carries the dedicated API key. Individual request addresses and
headers stay on the gateway.

To disable observation, remove the three startup settings and restart Jiro.
Earlier reputation evidence remains in the retained events. Keep the key and
deployment settings in private recovery storage.
