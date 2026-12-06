# Jiro

Jiro (formerly OpenWAF) is a self-hosted Go reverse proxy integrating OWASP Coraza and the OWASP Core Rule
Set with an embedded security administration console.

**Development preview.** Application, capacity, operational and independent-review
qualification remains open. The thirty-day pilot has yet to begin.

## Try Jiro on Linux

The [Compose quickstart](docs/COMPOSE-QUICKSTART.md) covers installing a
packaged Linux amd64 preview, verifying its provenance and preserving your
state across upgrades. See the [changelog](CHANGELOG.md) for preview changes.

For a source checkout on a Linux amd64 host with Docker Engine, Compose v2
and Buildx, run:

```sh
docker compose up --build --wait
```

Open the sample site at `http://127.0.0.1:18080/`, click its blocked page
link, and inspect the decision in the console at `http://127.0.0.1:18081/`.
Both listeners are local to the Linux host. The guide also covers sign-in,
troubleshooting and a verified backup.

![Security console](docs/images/dashboard.png)

## Current capabilities

- Hostname-routed applications with separate policies and bounded upstream pools.
- Application setup validation and a live route check before changing DNS.
- Real CRS inspection for supported HTTP bodies, with manual policy configuration.
- Application/client request rates, body-byte budgets, buffer shares and admission controls.
- Scoped rule exceptions, policy validation, revision history and rollback.
- Local roles, scoped automation tokens, MFA, passkeys and optional OIDC sign-in.
- Durable security events, acknowledged export and administration auditing.
- Optional [local feedback reports](docs/LOCAL-FEEDBACK.md) with administrator preview and download.
- Optional [webhook notifications for blocked requests](docs/NOTIFICATIONS.md).
- Optional [observe-only CrowdSec IP reputation](docs/IP-REPUTATION.md).
- Optional [review of routes discovered from Docker Compose labels](docs/DOCKER-DISCOVERY.md).
- Linux service packaging, certificate reloads, backups and recovery tooling.

## Other installation and development paths

- [Linux systemd package](docs/LINUX-OPERATIONS.md) for a managed Linux VM or host.
- [Developer builds](#developer-builds) for changing and testing the source.

### Developer builds

Source builds require Go 1.27.4 or later. Packaged builds use the pinned
toolchain.

On Windows, run the launcher from the repository root.

```powershell
./scripts/start.ps1
```

The launcher generates a local administrator token and prints the console URL.
The console defaults to http://127.0.0.1:8081 and the protected listener to
http://127.0.0.1:8080. Start an application at http://127.0.0.1:3000 or configure
its upstream in the console. A new installation creates a local policy file.

On Linux, build the server and configure a fresh administrator token.

```sh
go build -o bin/openwaf ./cmd/waf-server
export OPENWAF_ADMIN_TOKEN="$(openssl rand -hex 32)"
printf 'Local administrator token: %s\n' "$OPENWAF_ADMIN_TOKEN"
./bin/openwaf -config config/policy.json
```

## Evidence and operating boundaries

[Public evidence summary](docs/PUBLIC-EVIDENCE.json) records selected local
qualification results, toolchain/build identity and failed operating profiles.
Its associated [publication notes](PUBLICATION.md) describe provenance and
the private-artifact boundary. These are maintainer-run synthetic lab results.

Windows and Linux full checks include 5,193 CRS cases each. Resource pressure,
latency tails, VM scheduling gaps and same-source contention remain explicit
findings. Select an operating envelope using representative application traffic.

### Measured business workloads

Jiro `2.0.0-preview.4` passed a 30-minute HTTPS run with Dolibarr and
PrestaShop in a four-CPU, 4 GiB WSL2 lab. The workload modeled 100 ERP
users and 50 storefront visitors behind one client IP. It combined paced
traffic with browser logins, ERP record updates, cart writes and uploads.
The run handled 21,124 requests, measured 1.84 seconds for browser
navigation p95, and reconciled all 360 security events after one recovered
export failure. A separate one-minute repeat with more frequent browser
waves measured 2.11 seconds for navigation p95.

The one-minute 300 ERP / 150 storefront step missed its latency and CPU
targets on the shared four-CPU budget. It passed with separate gateway CPU
capacity and the same gateway quota, with browser navigation p95 at 1.99
seconds against a two-second target. Production sizing still requires
qualification on the intended deployment.
[HTTPS endurance and CPU comparison](docs/JIRO-2.0-HTTPS-ENDURANCE.md)

The bundled Coraza source contains a documented downstream ASCII-presence
performance patch. [Patch provenance](third_party/coraza/OPENWAF-UPSTREAM.json)
and [third-party notices](NOTICE) identify its origin and licensing.

The event and collector stores require SQLite DELETE/EXTRA synchronization on
every physical connection. They retain exclusive ownership while open.
Use the owning APIs for live inspection and a stopped-service checkpoint for
maintenance. Earlier DELETE/FULL results remain historical, and process-kill
results alone do not qualify physical power-loss recovery.
[Event delivery](docs/EVENT-DELIVERY.md) ·
[Ownership qualification](docs/M4-EXCLUSIVE-OWNERSHIP.md) ·
[M4 candidate ledger](docs/M4-CURRENT-CANDIDATE.md)

## Documentation

- [Architecture](ARCHITECTURE.md) and [roadmap](ROADMAP.md)
- [Applications and migration](docs/APPLICATIONS.md)
- [Body-byte controls](docs/CLIENT-BODY-RATE.md)
- [Shared-NAT abuse and endurance](docs/M4-NAT-ABUSE.md)
- [Linux operations](docs/LINUX-OPERATIONS.md)
- [Backup and recovery](docs/BACKUP-RESTORE-UPGRADES.md)
- [Linux amd64 candidate qualification](docs/JIRO-2.0-LINUX-CANDIDATE.md)
- [Mixed ERP and storefront load](docs/JIRO-2.0-SMALL-BUSINESS-SCALE.md)
- [HTTPS endurance and CPU isolation](docs/JIRO-2.0-HTTPS-ENDURANCE.md)
- [Contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md)

## Maintainer and licensing

Maintained by [sidimohammedbouabdallah22-eng](https://github.com/sidimohammedbouabdallah22-eng).
Qualification records distinguish measured outcomes from outstanding review
and release gates.

Jiro is licensed under [Apache-2.0](LICENSE). Upstream components retain
their own licenses and notices.
