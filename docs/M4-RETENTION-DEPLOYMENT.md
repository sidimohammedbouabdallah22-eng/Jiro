# Retention-index recovery and deployment qualification

16 November 2026. Package SHA-256
`29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9`
and server SHA-256
`20641e4d1f917aed34d0bd69eadbf07c1c82c6c883c0821284855c5b0c0320fb`
identify the package used throughout these runs.

## Coordinated source and clean-OS business recovery

Source capture `cfa961f6` restores both business applications and Jiro into
isolated replacement containers/directories. Independent checking reconciles
330 requests, eight browser sessions, eight new upload round trips and all
622 checkpoint files. Two initial and two new security records match receiver
bytes. Database schemas, ordered row dumps, application volume inventories,
policy and runtime identities verify.

Fresh capture `066eb686` moves the checkpoint onto a separately prepared
stock Ubuntu 24.04 amd64 VM, `openwaf-m2-24.04-d138ebb3`, with one vCPU,
four GiB RAM and a 32-GiB disk. Its machine identity differs from the donor.
Before installation it has empty Docker state and no Jiro account, service,
configuration, installation or state. The source distribution remains stopped
through activation and final capture.

Both applications' schema/row comparisons and application volume inventories
match. All 622 checkpoint files survive, and four new exact 700-KiB uploads
verify through four authenticated browser sessions. The verifier reconciles
161 HTTP requests and all four security records, with empty delivery state
and zero unexpected ingestion/write/export errors. Thirteen invalid claims
reject. The complete fresh rehearsal takes 1,627.179 seconds, including
provisioning checks, transfers, restore, browser checks, capture and shutdown.
This duration covers the whole rehearsal. A deployment recovery-time objective
requires its own measured acceptance. The VM and restored containers stop.

## Recovery-tool corrections and adverse evidence

Initial source attempt `b3d206e0` rejects its approximately 4.80-GB Dolibarr
volume against the previous three-GiB ceiling. The supported owned-lab volume
ceiling is now six GiB. Expanded recovery bundles must remain below sixteen
GiB, with fewer than 5,000 unique regular-file/directory members and the
existing path checks. Source volume inventory retains its 100,000-entry bound.

Outer captures use level-one gzip. Restored-volume verification streams gzip
output in one-MiB copy buffers with a 900-second child-process deadline.
Tar readers autodetect gzip and retained legacy uncompressed archives.
Byte and metadata inventories, stream hashes and manifest comparisons remain
required. Tests cover gzip/legacy reads, exact streams, error propagation,
child termination, expanded-size limits, duplicate members and unsafe paths.

The first clean target, `openwaf-m2-24.04-e3e39daa`, fails SSH before application
setup in capture `74301404`. Serial diagnosis establishes missing SSH host keys.
The provisioner creates missing host keys at boot and preserves them through
cloud-init. Prepare-only mode now requires an actual reboot, changed boot ID,
strict-host-key SSH and a successful server configuration check before marking
the OS prepared. The replacement target passes and then completes restoration.
The failed target's boot logs and preparation/failure reports remain retained.

Measured staging growth also exposes insufficient margin in an intermediate
space estimate. The completed fresh capture used that earlier estimate.
The reviewed preflight now reserves at least thirty GiB of host free space
and scales to three times checkpoint bytes plus eight GiB. A focused regression
checks the observed checkpoint size and a larger input. This additional
read-only preflight correction has unit coverage. Functional restore evidence
is bound to its frozen harness.

## Named TLS and administrator recovery

Capture `f6fb9ae4` independently verifies the private-CA names
`console.jiro.test`, `idp.jiro.test`, `application.test` and `portal.test`.
The protocol client and Chromium perform organization SSO, local administrator
MFA during provider downtime, restored SSO and restored local MFA. Browser
certificate validation rejects untrusted chains and incorrect hostnames.
Session cookies, sign-out and scoped access checks pass.

Real Keycloak/MariaDB recovery preserves provider signing keys, client secret,
issuer identity, local factor state and role/application bindings. Four
security records and 107 audit records reconcile, including pending delivery
at the checkpoint. Eighteen invalid claims reject. Local observations bind
the installed/running executable, policy and effective unprivileged systemd
service settings before and after recovery. Graceful shutdown passes.

## Alerts and watchdog supervision

Capture `61d745a3` independently verifies 15 deployed fault cases,
16 acknowledged alert transitions and
6 acknowledged supervisor transitions.
The shipped monitoring/alert timers and separate-account watchdog qualify.
The intentional storage-fault attempt remains explicitly unacknowledged.
Receiver evidence distinguishes accepted delivery, deduplicated retries and
recovery transitions. The VM finishes powered off.

## Storage housekeeping

The verified source archive retains the checkpoint and restored-volume bytes.
After verification, redundant guest staging files totaling 10,717,777,920 bytes
and four stopped recovery clones/volumes are removed with path, hash and label
guards. Guest trim succeeds. The host VHD retains its allocated size.

Five unused clone-input image copies, the failed clean target disk and the
superseded `7a5836f2` recovery VM disk are retired after ownership and stopped
state checks. These host files total 30,082,506,752 bytes, approximately 28 GiB.
The pinned base image, packages, private recovery archives, preparation records,
failure logs and verification reports remain available. Earlier VM recovery
can be reproduced by preparing a replacement target and restoring its archive.

## Remaining M4 gates

- Actual business-host storage, capacity/headroom and recovery-time acceptance.
- Deployment DNS, certificate trust/lifecycle, provider and factor recovery.
- Real operator-recipient delivery and independently hosted supervision.
- Independent security and downstream engine-patch review.
- Thirty consecutive reviewed business-pilot days and exit review.

The one-vCPU functional VM and named local private-CA profile define the scope
of this evidence. The prior four-CPU endurance profile remains separately
qualified. Deployment power-loss behavior and the historical 13-second stall's
unique cause remain open.
