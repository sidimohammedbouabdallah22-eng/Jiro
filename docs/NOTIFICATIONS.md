# Blocked-request webhook notifications

The optional `event-collector` process accepts Jiro's acknowledged event
exports and sends a short webhook notice for each newly collected
`blocked` event. The collector retains the original security event for
investigation. The gateway's exporters and the webhook worker retry
independently. This integration covers security-event notifications.
Continue using the pilot monitoring tools for service and host outages.

## Configure a Linux installation

The Linux package installs `openwaf-notifications.service` as an optional
service. It listens only on `127.0.0.1:9095` and stores its SQLite database
in `/var/lib/openwaf-notifications`. Use a stopped-service backup before
enabling notification delivery on an existing collector database.

1. Set up a webhook endpoint that accepts the JSON contract below. Give it
   a dedicated bearer credential of at least 32 visible ASCII characters.
   Save the credential in `/etc/openwaf/notification-webhook-token` as
   root with permissions `0600`. Use a separate randomly generated token
   in `/etc/openwaf/notification-ingest-token`, also owned by root with
   permissions `0600`. On a fresh installation you can generate it in a
   root shell with `(umask 077; set -C; openssl rand -hex 32 > /etc/openwaf/notification-ingest-token)`.
   Use the existing ingestion token when reusing an established gateway route.
2. Copy `docs/notifications.env.example` from the extracted package to
   `/etc/openwaf/notifications.env`. Fill in `JIRO_NOTIFY_URL`, verify
   `JIRO_NOTIFY_MAX_PENDING` and set the collector database budget in
   `JIRO_COLLECTOR_DB_MIB`. The URL must use HTTPS. Explicit loopback IPs
   can use HTTP for a local receiver. Put credentials in the token
   file. The URL accepts neither embedded credentials nor query strings.
3. Start the collector with `sudo systemctl enable --now openwaf-notifications`.
   Check `sudo systemctl status openwaf-notifications`.
4. Run `sudo systemctl edit openwaf` and add the following drop-in. If
   the gateway already exports to a different collector, drain its
   current export queue and back up both databases before changing its
   destination.

   ```ini
   [Service]
   LoadCredential=event-export-token:/etc/openwaf/notification-ingest-token
   Environment=OPENWAF_EVENT_EXPORT_URL=http://127.0.0.1:9095/v1/events
   Environment=OPENWAF_EVENT_EXPORT_TOKEN_FILE=%d/event-export-token
   ```

5. Restart the gateway during a maintenance window with
   `sudo systemctl restart openwaf`. Issue a known benign request to a
   test route covered by a policy deny. Confirm the blocked decision in
   **Security events**, then confirm the notice at the webhook receiver.

The Jiro container image also includes `event-collector`. Run it as a
separate container with its own persistent volume and
`--entrypoint /usr/local/bin/event-collector`. Give both containers
access to the ingestion credential and mount the webhook credential only
in the collector. Use an HTTPS collector listener with a certificate
trusted by the gateway for a connection across container IPs. The
simple loopback example above works when both processes share the same
host network namespace.

## Webhook contract

The adapter sends `POST` with `Content-Type: application/json`,
`Authorization: Bearer …` and an `Idempotency-Key` equal to the
opaque notice ID. The body contains exactly these version 1 fields.

```json
{
  "schema_version": 1,
  "id": "a9ac979f92d21a7be6a81f2857a7eae3f673117260e025fc2d68c742671b0059",
  "action": "blocked",
  "occurrences": 1
}
```

The body carries no client address, request URI, headers or matched data.
The endpoint should persist or deduplicate the notice by ID before returning
a 2xx. Delivery is at least once for queued notices, so duplicate attempts
are possible after an ambiguous response, crash or restore. The worker sends
one request at a time, applies a five-second timeout and retries failures
in order. Backoff increases from one second to one minute and honors numeric
`Retry-After` delays up to five minutes. Redirects are treated as failures.
While the first notice is failing, later queued notices wait in order.

## Monitor, recover and upgrade

Read `GET /v1/notifications/status` on the collector using its ingestion
token. `pending` and `max_pending` show queue utilization. `delivered`
and `skipped_queue_full` are persisted record counts.
`last_error` shows the latest delivery error in the current process.
Monitor increases in the skipped counter and sustained queue growth.

At the configured cap, the collector keeps acknowledging and storing
original events while counting additional notices as skipped. Skipped
notices are not automatically replayed. If the collector's event database
itself fills, the existing event export backpressure applies. Size and
monitor its disk budget separately from the notice count.

Restart with the same endpoint and database to drain the queue once
the destination recovers. A credential can be rotated without changing
the URL. The collector refuses to move pending notices to a different
endpoint. Omitting both notification flags pauses delivery of an
existing queue while still recording new notices within the persisted cap.

The first enablement migrates the collector database from schema 1 to 2
in a transaction. Back up the stopped collector with the existing
coordinated backup tool, including `-collector-db`. Store endpoint
configuration and credentials securely as separate recovery items.
Restore with a schema-2-aware collector and configure the same destination
before resuming delivery. Rollback to a schema-1-only collector requires a
compatible pre-enable backup and reconciliation of events collected since it.

[Event delivery](EVENT-DELIVERY.md) · [Backup and restore](BACKUP-RESTORE-UPGRADES.md)
