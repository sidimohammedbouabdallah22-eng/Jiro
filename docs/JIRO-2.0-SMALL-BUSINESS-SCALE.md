# Jiro 2.0 small-business workload scale

The scale screen uses the exact gateway and collector executables from the
`2.0.0-preview.4` Linux amd64 Compose archive, the existing Dolibarr and
PrestaShop fixtures, and the 192 KiB/s lab body-rate profile. The WSL2 lab
slice provides four CPUs and 4 GiB. The gateway is capped at 2.5 CPUs and
512 MiB. This is the HTTP business path in the owned lab.
[Earlier capacity profile](JIRO-2.0-BUSINESS-CAPACITY.md)

The target represents 100 active ERP users and 50 active storefront
visitors. A modeled ERP user makes one request about every 20 seconds
across invoice reads, customer reads and login page visits. A storefront
visitor makes one request about every 10 seconds across product, home
and search views. This adds about ten requests per second at the target,
with deterministic variation in arrival intervals. Four real Chromium
sessions per wave exercise logins, business pages, browser assets and ERP
document transfers during every load step. Modeled users reuse fixture
credentials for API reads and do not represent 150 distinct browser
sessions or production accounts.

The screen ramps through 50/25, 100/50, 200/100, and, if headroom remains,
400/200. It repeats 100/50 behind one client address and replays a ten-second
opening wave of 150 login-page requests. The opening wave measures opening
pages only. A matched browser-free read window compares the same request
schedule directly against the applications and through Jiro to help
locate bottlenecks.

Each sustained step requires at least 99% successful scheduled operations
per application, a two-second p95 for reads and browser navigation, at
most 80% mean slice CPU, intact browser uploads and exact event accounting.
The driver limits outstanding operations and counts any missed arrival
slots against the offered workload.

The initial preflight used a storefront search URL that returned a
canonical redirect, so it ended before the workload. The measured
run uses the search route registered by the existing fixture.

## Measured operating range

The December 5, 2026 evidence check verified the five 60-second mixed
steps. The counts include browser traffic and controlled security probes.

| Modeled ERP / storefront | Source addresses | Gateway requests | Browser navigation p95 | Mean CPU | Outcome |
| --- | --- | ---: | ---: | ---: | --- |
| 50 / 25 | Four | 925 | 1.15 s | 36% | Pass |
| 100 / 50 | Four | 1,232 | 1.17 s | 45% | Pass |
| 100 / 50 | One | 1,232 | 1.12 s | 44% | Pass |
| 200 / 100 | Four | 1,832 | 1.27 s | 65% | Pass |
| 400 / 200 | Four | 2,980 | 2.55 s | 90% | Fail |

Both target steps completed 301 ERP and 305 storefront operations
with valid responses. The 200/100 step completed all 1,211 scheduled
operations. The 400/200 step exceeded the resource and responsiveness
budgets. The hottest measured 60-second slice window reached 98% CPU,
and PrestaShop hit its application admission limit on 84 requests.
The 84 include 62 paced product, search, or home operations, 21 browser
requests and one controlled probe. Dolibarr completed all 1,202 of its
scheduled operations in that step. Peak memory was 1.73 GiB for the lab
and 180 MiB RSS for the gateway.

The browser-free 400/200 reference windows each completed 1,204 paced
requests. ERP p95 was 39 ms direct and 85 ms through Jiro, and
storefront p95 was 324 ms direct and 452 ms through Jiro. The mixed ramp
and the control use different browser concurrency. The controls locate
the failure at the combined workload under this profile and show
healthy application reads at the same offered background rate in
isolation. The ten-second shared-source opening wave returned all 150
login pages successfully.

The checker accounted for 9,562 gateway requests, 50 checksum-verified
uploads, and 76 durable records representing 143 occurrences. All
records were acknowledged, with zero failed export attempts. The
runner restored the fixture policy and stopped the owned lab. Evidence
is retained locally under `m4-business-abuse-0f536258`.

The tested range supports the modeled 100/50 target and establishes
200/100 as the largest passing step. The two highest steps bracket
short-run capacity for this profile. The next
qualification should run 100/50 and an intermediate step for longer
over HTTPS on the Linux Compose host, using logged-in writes and
uploads to match the intended deployment's workload.

## Running the screen

Use the transport and owned WSL fixture from the earlier capacity
qualification. Supply `--business-scale` in place of `--business-peak`.
Then run `scripts/check-business-scale-evidence.py` with the retained
`result.json` and the binary transport archive.
