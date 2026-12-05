# Jiro 2.0 business workload qualification

The owned Linux amd64 WSL2 lab runs the gateway and collector binaries from
the `2.0.0-preview.4` Compose archive under systemd. The existing Dolibarr
and PrestaShop application fixtures and their databases run in containers.
The lab slice is limited to four CPUs and 4 GiB. The gateway is limited
to 2.5 CPUs and 512 MiB, with GOMAXPROCS set to 3. This run measures
the application path over HTTP in the lab. Compose startup and TLS
renewal have separate qualification evidence.
[Linux candidate evidence](JIRO-2.0-LINUX-CANDIDATE.md)

Each measurement phase lasts 60 seconds. Chromium runs four waves of
authenticated ERP and storefront activity, including catalog and account
views and parallel ERP document upload and download. The same gateway also
handles paced authenticated invoice reads and storefront product reads.
The baseline offers two reads per second per application, and the two peak
phases offer six per second per application alongside the browser traffic.
The last phase uses the same TCP peer address for both apps to exercise
shared-source limits.

The lab adds a temporary exact-path deny rule to each application so a
known number of security events can be checked during normal traffic.
The evidence checker matches the denial response IDs with the stored
events, compares sender and collector rows, checks acknowledgement totals
and verifies that the export outbox is empty. It also checks file hashes
and request totals. Capacity requires each application to complete at least
90% of scheduled reads, all attempted reads to succeed with the expected
content, p95 navigation and read latency at most two seconds, and aggregate
CPU at most 80% of the lab allocation.

The first attempt stopped before traffic because the marker was added at
the wrong level in the multi-application policy. The gateway refused that
schema. The corrected fixture adds the rule inside each application's
policy. The failure capture is retained as `m4-business-abuse-92a72ef6`.
The next attempt passed the baseline browser workflows and stopped at
the second phase when the harness tried to add the same rule ID again.
The runner now reuses the existing marker across phases. That initial
baseline evidence is retained as `m4-business-abuse-34ec46df`.

## Initial capacity result

December 5, 2026. The 160 KiB/s client body rate with a 128 KiB/s
upload reservation completed the full measured sequence. The evidence
checker verified the result. The profile missed its capacity gates.

| Phase | Navigation p95 | ERP reads completed | Storefront reads completed | Storefront read p95 | Mean slice CPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 2.270 s | 120/120 | 105/120 | 2.234 s | 37.2% |
| Peak, separate sources | 1.658 s | 360/360 | 266/360 | 1.344 s | 46.0% |
| Peak, shared source | 1.309 s | 360/360 | 349/360 | 0.468 s | 53.4% |

All attempted invoice and product reads returned the expected content.
The scheduled-read figures include missed arrival slots after a worker
was delayed. Each cohort used four paced readers. Both peak phases
recorded a legitimate 429 on the ERP upload route. The response and
event attributed each refusal to the client request-body rate limit.
The 28 accepted uploads passed file size and SHA-256 verification.

The checker accounted for 3,424 gateway requests and reconciled all 38
durable events, including 36 controlled denials and two upload refusals.
The export queue and spool emptied after five failed export attempts.
There were no ingest timeouts, queue drops or failed writes. The longest
write attempt was 4.521 seconds. This timer covers the complete write
attempt. Gateway admissions recorded zero queued requests. The allocation
peaked at 1.34 GiB across the three
phases. The runner restored the fixture hostnames and policy and
stopped the owned lab. Evidence is retained under
`m4-business-abuse-ca7c1eae`.

## Direct storefront timing control

A fresh start of the same storefront fixture returned the first
direct product read in 2.362 seconds. The lab resets PrestaShop's
domain and clears its Smarty cache during fixture startup. After the
initial request, alternating direct and protected warm windows each
completed all 80 product reads at four reads per second. Their p95
latencies were 234 and 177 ms direct, and 183 and 188 ms through
Jiro. This control exercised the product reads without concurrent
Chromium sessions and confirmed a delay on the upstream path after
startup. It establishes warm read timing at four reads per second.
The control is retained under `m4-business-abuse-2725ff33`.

## Passing repeat

The lab repeated the same mixed workload at 192 KiB/s aggregate
per-client body rate and 160 KiB/s reserved for the ERP upload route.
The aggregate and reserved bursts stayed at 5 MiB and 4 MiB
respectively. Shipped defaults remain unchanged. The test also sampled
exporter health through the local protected status endpoint.

| Phase | Navigation p95 | ERP reads completed | Storefront reads completed | Storefront read p95 | Mean slice CPU |
| --- | ---: | ---: | ---: | ---: | ---: |
| Baseline | 1.172 s | 120/120 | 119/120 | 0.451 s | 35.1% |
| Peak, separate sources | 1.310 s | 360/360 | 360/360 | 0.391 s | 56.8% |
| Peak, shared source | 1.233 s | 360/360 | 360/360 | 0.398 s | 54.3% |

The checker verified 3,543 gateway requests and 30 uploads totaling
21,504,000 bytes. There were zero legitimate refusals or admission waits.
The gateway peaked at 173 MiB RSS, and the complete lab allocation peaked
at 1.32 GiB. All 36 controlled denials arrived and reconciled exactly.
There were zero failed export attempts across the run, 192 successful
health observations and a maximum write-attempt duration of 42.683 ms.
The earlier 4.521-second write attempt and five failed export attempts
remain in the initial-run evidence. Their cause remains open.

The repeat under `m4-business-abuse-d68ebe76` passes the short WSL2
profile. For release qualification, repeat the workload cold and warm on the
intended Linux Compose host for longer, including the configured HTTPS
routes, and retain sender and collector timing before selecting the
pilot's resource and body-rate budgets.

## Repeating the lab check

1. Run `scripts/prepare-peak-image-binaries.py` with the checksummed Compose
   archive and a new output directory. It verifies the OCI digests and
   writes a transport archive containing the two image executables.
2. Run `scripts/qualify-browser-nat.py --business-peak` with the transport
   archive supplied to `--package` and the existing owned lab manifest
   supplied to `--wsl-fixture`. The profile uses
   `--gateway-cpu-quota 250 --gateway-gomaxprocs 3 --nat-client-buffer-mib 24
   --nat-body-rate-kib 192 --nat-body-burst-kib 5120 --reserve-upload-body`.
   Use 160 KiB/s to reproduce the earlier body budget.
3. Run `scripts/check-peak-business-evidence.py` with the printed
   `result.json` path and transport archive. The detailed fixture captures
   are private operational evidence.
