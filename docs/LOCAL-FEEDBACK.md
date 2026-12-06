# Local feedback reports

Enable local feedback on an approved staging or trial installation. Jiro
writes an aggregate snapshot about once a minute and on clean shutdown. The
default is disabled. Collection starts at enablement and does not read old
security events. The collector runs inside the gateway and has no upload
destination or network client.

## Enable in Docker Compose

Set `JIRO_FEEDBACK=1` in the environment used to start or recreate the
gateway. For the packaged demo, run this from the verified unpacked bundle:

```sh
JIRO_FEEDBACK=1 docker compose -p jiro-preview up -d --wait
```

Keep this setting in the staging deployment's own Compose environment so
future container re-creation retains it. The named volume holds
`policy.json.feedback.json` alongside the policy.

## Enable on Linux with systemd

Add or replace `JIRO_FEEDBACK=1` in `/etc/openwaf/openwaf.env`. Restart
`openwaf.service` during an approved window. The feedback file is
`/var/lib/openwaf/policy.json.feedback.json`. A direct server invocation can
use `-feedback`. To stop collection, unset the environment flag or set it to
zero and restart. Existing saved aggregates remain local. An operator can
delete the feedback file after stopping or disabling the service.

## Review and share

1. Sign in as a deployment administrator and open **System**.
2. Choose **7 days** or **30 days** under **Local feedback report** and
   select **Preview report**. The report shows available UTC days and can
   show a partial period. Allow a minute for recent requests to appear.
3. If you have verified that a Jiro rule interrupted legitimate work, enter
   its numeric rule ID once for that finding. This adds an audited,
   administrator-counted observation.
4. Select **Download report**. Share that JSON only after organizational
   approval. The existing events and audit export features serve local
   operational investigations and can contain deployment details.

The report includes releases, request outcomes, HTTP 408/504 counts,
bucketed gateway processing time, sampled Go heap and Linux CPU/RSS, event
persistence and delivery failures, and confirmed false positives by rule ID.
The latency p95 is the upper end of a bucket and is empty when the relevant
bucket exceeds five seconds or no positive durations were sampled. Gateway
processing time and browser navigation time measure different things.
CPU is average process CPU expressed as cores over each sample interval.
The displayed peak is the largest sampled interval. Linux process metrics
are zero when unavailable.

The aggregate schema contains no client addresses, hostnames, URLs, queries,
headers, payloads, account names, credentials, paths, or request records.
Only the last 30 UTC days are retained during collection. Collection allows
up to 128 distinct manually confirmed rule IDs per UTC day. The bounded
schema keeps the downloaded JSON under 1 MiB. A crash can lose changes since
the last snapshot. The feedback file is independent of security-event
retention, placement, and the optional in-house event collector.
