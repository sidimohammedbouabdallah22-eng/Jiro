# Jiro 2.0 Compose business rehearsal

This rehearsal uses the owned Ubuntu WSL2 lab. The intended pilot host
still needs its own qualification. The rehearsal starts both the gateway
and the event collector as non-root containers from the checksum-verified
Linux amd64 `2.0.0-preview.4` image. Both run with a read-only root
filesystem and bind-mounted private lab state. The business hosts remain
reachable only through the lab's loopback listeners.

The one-minute preflight passed with both services in the same four-CPU
slice as the application fixtures. It covered 1,310 requests, ten verified
uploads, one ERP update, four cart round trips, and twelve reconciled
security events. It reached 1.154 seconds for browser navigation p95 and
recorded zero export failures. Evidence is retained as
`m4-business-abuse-1c15eadc`.

The sustained rehearsal uses the same 100 ERP / 50 storefront workload
and verified image. Jiro keeps its 2.5-CPU quota and 512 MiB limit. The
gateway and collector move to CPU threads 4–6, and the two applications,
databases, and relays keep the four-CPU, 4 GiB slice on threads 0–3. This
gives the gateway CPU capacity separate from the origin budget on the
same host.

The HTTPS traffic uses one client source address. The run includes paced
reads and navigation, authenticated Chromium sessions, ERP writes with
read-back, storefront cart changes, document uploads, and a separate
opening wave. The evidence checker independently verifies the application
outcomes, gateway binary and container identities, CPU placement, storage
observations and durable receipts.

## Sustained result

The 30-minute Compose run passed on December 5, 2026. All 17,995 paced
requests and 60 authenticated browser sessions completed successfully.
All 150 opening-wave requests returned HTTP 200.

| Measurement | Result |
| --- | ---: |
| Gateway requests, including warmup and opening wave | 21,121 |
| Browser navigation p95 | 1.969 s |
| Verified ERP updates / storefront cart round trips | 30 / 15 |
| Verified uploads | 32 |
| Reconciled durable events / failed export attempts | 360 / 0 |
| Origin slice CPU, busiest minute | 20.5% |
| Gateway and collector share of the gateway quota, busiest minute | 11.4% |
| Gateway peak RSS | 167 MiB |
| Longest observed write attempt | 334 ms |

The run had 1,826 successful exporter samples. The checker verified
the packaged image ID and the sampled non-root container processes.
The gateway and collector containers were removed, the fixture
configuration was restored, and the owned WSL lab was stopped.
Evidence is retained under `m4-business-abuse-d689e0d9`.

Browser navigation p95 cleared the two-second target by 31 ms.
The run establishes the lab result with the tested browser schedule.
The pilot host still needs its own measurement.

## Localized ERP follow-up

A separate one-minute run on 5 December used the same preview image,
isolated CPU placement and 100 ERP / 50 storefront profile. Dolibarr
stored a localized customer note sent as direct UTF-8 JSON. Its readback
matched and the original note was restored. The captured request SHA-256
matched the serialized UTF-8 request. The write and readback took 256 ms.
Pass `--require-localized-notes` to `scripts/check-business-https-evidence.py`
to require a successful request with those UTF-8 bytes for each scheduled
note and verify the corresponding readback. Earlier ASCII-only reports
remain verifiable with the standard options.

The evidence checker reconciled 1,310 gateway requests, four storefront
cart round trips, ten verified uploads and all 12 controlled security
events. Browser navigation p95 was 1.729 s and export recorded zero failed
attempts. The harness restored the fixture policy and stopped the owned
WSL lab. Evidence is retained under `m4-business-abuse-3f7ea908`.

Dolibarr still transmits the attachment itself as base64. The successful
localized note establishes short UTF-8 workflow compatibility alongside
uploads. Large direct UTF-8 inspection has separate
[CPU measurements](M4-CPU-QUALIFICATION.md#localized-document-metadata).

## Repeat the workload

Run the existing HTTPS qualification with `--compose-preview` pointing
to the unpacked, checksummed preview bundle. Add `--isolated-gateway`
for the independent CPU allocation. The Compose definition is generated
for the isolated qualification fixture. Use the
[Compose quickstart](COMPOSE-QUICKSTART.md) for a clean preview installation.
[Earlier HTTPS evidence](JIRO-2.0-HTTPS-ENDURANCE.md)

For the native Linux pilot repeat, record the Compose version, image
digest, CPU allocation and storage mount for each service. Use a staging
copy of the business data, real test accounts, the deployment's HTTPS
hostnames and a collector reachable on that network. Keep write traffic
on reversible fixtures, and verify application and outbox state after
the run. A native host repeat also needs the storage timing capture to
distinguish gateway, collector and host I/O delays.
[Native Compose staging preflight](DEPLOYMENT-PREFLIGHT.md#inspect-a-native-linux-compose-staging-host)
