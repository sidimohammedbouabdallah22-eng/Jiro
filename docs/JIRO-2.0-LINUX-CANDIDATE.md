# Jiro 2.0 Linux amd64 candidate qualification

The Go vulnerability scan superseded the `preview.3` archive for
deployment. Its Go 1.27.3 toolchain was affected by GO-2026-6859.
`preview.4` uses Go 1.27.4, which contains the fix. The older results
below remain tied to their original archive.
[Go advisory](https://pkg.go.dev/vuln/GO-2026-6859)

## Patched build identity

The local `2.0.0-preview.4` Compose candidate was built from commit
`84d7e5c07923779b7da91fef21c43d4227fd74b6`. The Coraza, CRS and
recommended-configuration pins stayed the same.

| Item | Verified identity |
| --- | --- |
| Archive | `jiro-2.0.0-preview.4-linux-amd64.tar.gz` |
| Archive SHA-256 | `ac6ec3ea5706f1d6d48ff84b46d79c51f7430bbde524894714f7aed300672fca` |
| Image ID | `sha256:834ada739fe5faf16cfd4b06ad3ba30d02413819d87286438b6048ae4edc6432` |
| Go toolchain | `go1.27.4` |

The patched gateway and collector binaries passed `govulncheck`
symbol scanning. The exact image repeated the two-hostname renewal
drill with 32 successful TLS probes, passed the four offline rule
fixtures, and restored all 15 event receipts after the acknowledgement
loss and restart drill.

The patched archive also passed a clean Compose install, named MFA
and scoped access, restore with the replacement factor, and upgrade
compatibility with the preceding preview. The same-volume rollback
was a compatibility rehearsal with disposable state. A deployed
recovery should use an executable with the security fix.

The separate Go 1.27.4 pinned-rule qualification passed the unit and
integration checks, vet, the dependency scan, and 48 connector
comparison cases. It passed all 5,193 CRS cases using the reviewed
platform profile, which adapts 16 fixture expectations. The run
reported zero failures, skips, or errors and produced a checksummed
Linux amd64 rule candidate package. Activation still requires a
review manifest.

The exact patched gateway and collector binaries also completed the
joint Dolibarr and PrestaShop capacity screen on the owned WSL2 lab.
Latency, fixture tuning, and event reconciliation are recorded together
with the capacity gates.
[Joint business capacity](JIRO-2.0-BUSINESS-CAPACITY.md)

## Original build and lab

The local `2.0.0-preview.3` Compose candidate was built from commit
`377bc53cd11ef81d3d08da8fc5dd4df530154b60` on December 2, 2026.

| Item | Verified identity |
| --- | --- |
| Archive | `jiro-2.0.0-preview.3-linux-amd64.tar.gz` |
| Archive SHA-256 | `fac4968e554d3d5bda40eec5938d3e0058752a458b702798950207012bb4efe8` |
| Candidate image ID | `sha256:38230b23e8fb9ae70680d4d33f4185e5d3e2f757dd0d42bec9b6275f5ad81a1e` |
| Prior image ID | `sha256:ae0a3e4edf663475afa03c1738875045651a6922ba4c4005e415c9a87e27e3ab` |
| Linux lab | Ubuntu 24.04.5 LTS on WSL2, x86-64 |
| Container runtime | Docker Engine 29.1.3 and Compose 2.40.3 |

## Clean install and restore

The clean-install drill started with an empty Docker daemon and no state
volumes. The archive and its internal checksums passed, and the loaded
image matched the recorded identity. Jiro started as UID 10001, returned
the sample upstream response, and recorded a 403 for the configured
fixture path. Container recreation preserved the bootstrap credential
and the event. The offline backup verified and restored to a separate
directory. The restored policy compiled, and the original instance
resumed with the same event.

## Upgrade and same-volume rollback

The offline compatibility check passed on a checkpoint from
`2.0.0-preview.2`. After cutover, the candidate served traffic and
preserved the previous policy, bootstrap credential and event. The
candidate then stored a second fixture event. The prior image passed
compatibility against the current checkpoint and served the same
volume with both events intact.

## Rollback after a feature changes state

The checkpoint rollback drill exercised the collector schema boundary
using both exact images. The candidate stored a blocked event at the
collector and queued its notice while the webhook destination was
unavailable. The current tools checked the prior binary against this
coordinated checkpoint and rejected the downgrade with no restore
directory created. The pre-feature checkpoint restored into a separate
directory, and the exact prior image authenticated, read its retained
event and served the sample response from that state. The newer policy,
event database, collector database and bootstrap credential matched their
original byte hashes after rollback preparation.

The initial rollback fixture used an unbound sender. The coordinated
backup guard rejected it. The passing drill used an export-bound sender
and a real collector receipt. The first clean-daemon run passed the
product checks and left a mounted lab namespace during teardown. The
lab runner was updated to release that mount before removing its scratch
directory and restoring the usual lab daemon.

Run the drills from a checkout on an isolated Linux amd64 Docker host.
Supply the two extracted bundles, and leave the demo listener ports free.

```bash
bash scripts/qualify-compose.sh /path/to/preview.3
bash scripts/qualify-compose-upgrade.sh /path/to/preview.2 /path/to/preview.3
bash scripts/qualify-compose-checkpoint-rollback.sh /path/to/preview.2 /path/to/preview.3
python3 scripts/qualify-compose-identity.py /path/to/preview.3
```

## Named administrator MFA

On December 4, 2026, the same archive passed identity qualification
in an isolated Compose project. A named administrator enrolled TOTP,
signed in, and supplied a fresh code to require MFA for administrators.
Jiro refused password-only sign-in for the enrolled account and refused
reuse of an accepted code. An existing password-only session and a new
unenrolled administrator session both lacked configuration access.

## Scoped access

The assigned operator saw only the storefront configuration and
storefront event. Jiro denied cross-application event queries and
deployment-wide operations. A permitted edit changed only the
storefront. An automation token inherited the assignment, could read
the storefront event, and was refused ERP events and deployment
health. The revoked token was refused on subsequent use.

## Credential recovery and clean restore

The bootstrap credential reset the test authenticator while administrator
MFA enforcement stayed enabled. Recovery revoked the former named
session and its automation token. The account received enrollment-only
access, enrolled a replacement factor and regained access with a
fresh code. The old factor was refused.

A stopped-service backup restored into a separate directory and
booted under the exact candidate image. The restored deployment
accepted the replacement factor, preserved enforcement and the
operator's application assignment, and refused both previously
invalidated automation credentials. It retained the audit outcomes
for MFA recovery and token revocation and served the fixture application.
The first fixture run requested 200 audit records and reached the
100-record API limit. The passing run used the supported default page.

## Certificate renewal

The release-image gateway and administrator binaries ran with the
Linux package's Certbot hooks in an isolated Ubuntu lab. The Pebble
test CA issued a certificate for two application names. A timer-driven
renewal rotated the key, and the running gateway served the new
certificate with 28 successful HTTPS probes during cutover. The
publication hook rejected a mismatched certificate and key, and the
gateway served the prior and new certificates on explicit rollback and
reselection. The dashboard API reported a certificate that was still
current and then confirmed a second live renewal through the systemd
socket. This drill used a private test CA.

## Rule updates

The release-image administrator reported the pinned Coraza build and
CRS 4.30.0 digest. It accepted a matching Ed25519 policy pack and
refused a pack signed by the same test key that specified a different
CRS digest. Offline replay passed four fixtures, including the ERP
route outside the pack scope. This validates the installed build's
compatibility check. The release image retains its original rule pins.

## Durable event delivery

The release-image gateway, collector and administrator ran against a
disposable application and a loopback relay. During the collector
outage, 30 ordinary requests succeeded and the gateway recorded
12 blocked events and three detection events. All 15 records remained
pending after a gateway restart. The collector committed them, then
the relay dropped the acknowledgement. The sender kept the entries
pending and retried them after a collector restart. The sender and
collector reconciled at 15 records and 15 occurrences, and the
coordinated backup and restore preserved those counts and digests.

The first delivery fixture assumed that all successful requests would
be absent from security-event logging. Its numeric Host produced
30 allowed detections. The passing run used a DNS hostname and added
separate labeled detection requests so both record classes were checked.

The operational drills used disposable accounts, a test authenticator
and isolated application state. Independent review, representative
peak capacity testing and the deployment-bound pilot remain release
gates.
