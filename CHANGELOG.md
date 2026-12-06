# Changelog

## Unreleased

- Added [local feedback collection](docs/LOCAL-FEEDBACK.md) for 7-day and
  30-day aggregate reports, with administrator preview and download.
- Included checksummed pilot preflight tools in Compose preview bundles.
- Updated the build toolchain to Go 1.27.4 for GO-2026-6859.
- Added a reproducible HTTPS business workload and evidence checker. The
  30-minute 100 ERP / 50 storefront test passed with 21,124 requests.
  The 300/150 comparison records the shared CPU limit and the isolated
  gateway result. [Qualification report](docs/JIRO-2.0-HTTPS-ENDURANCE.md)

- Added a Certbot deploy hook to the Linux package. It publishes renewed
  frontend certificates and keys atomically and retains earlier versions
  for rollback.
- Qualified HTTP-01 issuance and scheduled renewal against a local ACME CA,
  including live activation, invalid-pair rejection and rollback.
- Added expiry countdowns for frontend and management TLS and an
  administrator-only Certbot renewal check for configured Linux deployments.
- Added local request and response policy replay and console export of unsaved
  policy drafts.
- Added event-linked scoped exception drafts and a review dialog that shows the
  policy diff and checks replay fingerprints before displaying results.
- Added durable, audit-backed approval of a reviewed draft, a separate staged
  activation step and a shortcut to review the previous revision for rollback.
- Added a signed declarative policy pack preview with application scoping,
  dependency checks and replayable drafts.
- Added installed policy pack inventory, reviewed upgrades and disablement,
  and restoration of pack state through policy history.
- Added a standalone collector webhook adapter with a bounded durable
  notification queue, retry and saturation accounting.
- Added opt-in, observe-only CrowdSec IP reputation with application scoping,
  expiring decisions, event provenance and stale-feed monitoring.
- Added opt-in Docker Compose route discovery with loopback-only upstreams
  and audited replay, staging and activation.

## 2.0.0-preview.2

- Added a preflight to **Add application**. It checks the draft against the
  current deployment, including TLS certificate coverage when configured.
  Creating the route remains a separate action.
- Added `waf-admin check-route` for checking a live hostname, frontend TLS,
  expected response and redirect behavior before changing DNS.
- Added a GitHub Actions workflow for Linux amd64 preview archives, SHA-256
  checksums, a gateway image software inventory and build provenance.
- Verified the local preview archive, including the route check, and tested
  upgrade from preview.1 and rollback across the two packaged images.

## 2.0.0-preview.1

- Added a Linux amd64 Compose demo and an image bundle that installs without
  compiling Jiro. The demo uses persistent state and a loopback-only console.
- Added an authenticated container health check and documented the backup,
  version-change and rollback procedures.
- Qualified startup, sample routing, persistence, backup and restore in Docker
  on Ubuntu WSL2. A two-image rollback drill preserved events recorded before
  and after cutover.
