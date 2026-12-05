# Jiro 2.0 HTTPS business endurance

This screen uses the exact Linux amd64 gateway and collector executables
from the `2.0.0-preview.4` Compose archive. It runs them in the existing
owned WSL2 service slice with Dolibarr, PrestaShop, and their databases.
The common budget is four CPUs and 4 GiB. The gateway is capped at
2.5 CPUs and 512 MiB. This measures the HTTPS application path and
several business workflows in the lab. Compose lifecycle and deployment
capacity need a separate run on the intended host.

Jiro terminates TLS and forwards traffic to the private HTTP origins.
The test generates a dedicated CA and certificate for the two fixture
hostnames. Python validates the CA and hostname. Chromium uses the
fixture leaf's public-key pin for the automated lab session, and its
API client receives the fixture CA. No trust-store change is needed.
The same client address serves both applications during the run.

The target sends paced requests from 100 modeled ERP users and 50
modeled storefront visitors for 30 minutes. Four authenticated
Chromium sessions run per browser wave. A seeded customer note is
updated and read back each minute and restored at the end. The
customer snapshot ignores the write timestamp of that fixture row
during comparison. The storefront canary adds and removes a test
item and checks the restored cart. ERP uploads are downloaded and
verified byte-for-byte. After the sustained phase, the opening wave
adds 150 HTTPS login-page requests over ten seconds.

The retained evidence includes minute CPU budgets, gateway request
counts, browser and paced-client response outcomes, and the local
and collector event databases. Chromium goes through opaque TLS
tunnels. Its workflow checks come from its browser report, and its
traffic contribution comes from the gateway counter after subtracting
the individually recorded paced-client requests.

The first preflight used a certificate inside the gateway's expiry
warning window. The second reached the TLS handshake and exposed a
missing CA key-usage extension. The lab now issues its test pair
outside the expiry warning window and specifies the CA signing usage.

## 30-minute target result

December 5, 2026. The 100 ERP and 50 storefront target passed behind one
shared source address on the four-CPU, 4 GiB lab. All 17,995 paced
operations succeeded. Browser navigation p95 was 1.842 seconds, ERP
upload/download p95 was 3.731 seconds, and all 60 browser sessions
passed. All 150 requests in the opening wave returned HTTP 200.

| Indicator | Verified result |
| --- | ---: |
| Gateway requests, including opening wave and warmup | 21,124 |
| ERP updates verified by read-back | 30 |
| Storefront cart round trips | 15 |
| Uploads verified by content hash | 32 |
| Durable events reconciled | 360 |
| Mean slice CPU | 21.3% |
| Highest observed minute CPU | 27.5% |
| Peak slice memory | 1.39 GiB |

The storage sampler recorded one failed export attempt. At roughly
27 minutes and 35 seconds, two pending writes drained, the maximum
write-attempt duration reached 2.699 seconds, and guest I/O pressure
was elevated. All records were acknowledged and there were zero ingest
timeouts, queue drops, failed writes or pending records at the end.
The exporter had recovered by the next sample. The capture locates
the delay in an interval of I/O contention. Per-operation sync timing
on the intended Linux host is still needed to identify the cause.

The test restored the fixture customer note, storefront configuration
and policy, preserved the order data, and stopped the owned lab.
Restricted evidence is retained under `m4-business-abuse-89f00d48`.

The pre-publication check repeated the 100/50 workload for one minute,
with four browser waves spaced 15 seconds apart. All 606 paced operations,
browser workflows, ten uploads, and twelve security events passed their
functional checks. The busiest minute reached 46.8% CPU, and browser
navigation p95 was 2.110 seconds against the two-second target. This
denser browser schedule missed the latency objective. Evidence is retained
under `m4-business-abuse-6648ccc9`.

## 300 ERP and 150 storefront comparison

The shared-budget 60-second midpoint completed all 1,812 paced
operations, ten verified uploads, one ERP update, and four cart
round trips. It reached 88.6% CPU in the busiest minute and 2.456 seconds
for browser navigation p95. The last browser wave extended work to
68.3 seconds. Those values exceeded the 80% CPU, two-second p95 and
65-second browser coverage budgets. There were no rate-limit refusals,
overload rejections or export failures. Evidence is retained under
`m4-business-abuse-81360f74`.

The repeat kept the original four CPUs for the apps, databases and
relays and moved the gateway and collector to three other CPU threads
on the same host. Jiro's 2.5-CPU quota, memory limits and policy stayed
the same. Its CPU allowance was now independent of the backend slice's
four-CPU allowance, so the combined test used more CPU capacity.

The isolated run passed its one-minute gates. Browser navigation p95
fell to 1.992 seconds, eight milliseconds below the target. Backend
CPU reached 75.0% in the busiest minute and Jiro with its collector
averaged 36.8% of the gateway quota. All 1,812 paced operations, ten
uploads, four carts, and one ERP write completed. All twelve events
reconciled with zero export failures. Evidence is retained under
`m4-business-abuse-432f82ba`. The narrow p95 margin calls for a longer
repeat on the intended Linux Compose deployment before assigning it
a 300/150 pilot load.

## Repeating the lab

Run `scripts/qualify-browser-nat.py --business-https-minutes 1` with
the existing owned WSL fixture and checked image-binary transport.
Then set the duration to 30 minutes. Use the 192 KiB/s body profile
with the 5 MiB body burst and reservation from the earlier capacity
screen. The one-minute `--business-https-midpoint` run applies
the same checks to 300 modeled ERP users and 150 storefront visitors.
Add `--isolated-gateway` on the owned WSL lab for the independent
gateway CPU allocation comparison.
Verify each retained result with `scripts/check-business-https-evidence.py`.
[Business load scale](JIRO-2.0-SMALL-BUSINESS-SCALE.md)
