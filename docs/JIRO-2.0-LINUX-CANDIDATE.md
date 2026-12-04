# Jiro 2.0 Linux amd64 candidate qualification

## Build and lab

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

These results cover local Compose qualification with disposable
accounts, a test authenticator and isolated application state.
Independent review, deployment-specific qualification and the
deployment-bound pilot remain release gates.
