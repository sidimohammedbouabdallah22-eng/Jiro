# M4 fresh-OS business and phone-state recovery

19 November 2026. The corrected full restore and post-restore OS reboot pass.
Nineteen recovery checks and both browser phases pass after restart. The
maintainer signs in using the existing password and phone factor on the restored
OS, with password-only login rejected. Windows and native Ubuntu evidence gates
pass. The disposable VM is retired and approximately 31.7 GiB is free on Windows.
M4 and business pilot entry are open.

## Qualification scope

The destination is a newly provisioned Ubuntu 24.04 amd64 VM with one vCPU,
four GiB RAM and a 24 GiB logical disk. Its VM UUID and guest machine identity
differ from the running reference. Clean application paths and service identity,
a verified cloud-image checksum, reboot and strict SSH host-key checks precede
installation. Both guests share the physical Windows PC.

The selected runtime package is
`29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9`.
The server SHA-256 is
`20641e4d1f917aed34d0bd69eadbf07c1c82c6c883c0821284855c5b0c0320fb`.
Policy revision 2 has SHA-256
`350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94`.

The recovery inputs are the preserved coordinated business checkpoint and its
encrypted post-phone native supplement. Their hashes match the recovery points
previously read back from Drive. This run uses the local copies. The prior
independent-key retrieval proof applies to the same supplement plaintext.
The recovered administrator's phone sign-in is bound to this guest's running
process, executable and policy hashes.

## Observations and fixes

The installer and packaged service exercise pass, including TLS renewal,
authorization, revocation, restored security events and independently retained
administration audit receipts. The audit verifier now waits for acknowledgements,
closes the collector's exclusive SQLite owner and then inspects receipts.

The business restore compares all three database schemas and row sets against
the checkpoint. Both Dolibarr volume inventories include file contents,
ownership and modes. The document volume covers 4,805,670,792 bytes and 6,811
entries. Four application/database image digests are imported into an empty
daemon. Native Jiro files match the post-phone manifest before activation,
including policy, accounts, audit, event databases and bootstrap credential.

The corrected full repetition verifies enforced administrator MFA, the restored
test administrator, scoped SSO, the rotated signing key, revoked automation
token rejection, older-bootstrap rejection, both business canaries, service
confinement and service restart. Two real browser phases verify certificate
trust, hostname rejection, strong authentication, roles and logout revocation.
The fresh bootstrap now explicitly sets group traversal permissions under a
restrictive umask. Business canaries restore the proxy certificate trust
material alongside the management/provider CA.

## Storage and interruption handling

Bulk image and document inputs are streamed. Volume inventory inspection also
streams. The provisioner enables discard and releases its temporary cloud-image
copy after cloning. Completed service-test fixtures and the reproducible Go
build cache are retired. Frozen older archives can use lossless NTFS compression
with full before/after SHA-256 comparison.

The first Windows transfer controller stopped at its storage reserve while the
guest continued restoring. The retained guest completion record verifies the
restored outputs. Both bulk inputs were independently retransmitted and hashed
over SSH. This interruption remains in the evidence. The controller now runs
the guest job in a bounded systemd control group, saves each producer receipt
and stops the remote job during cancellation. A native cancellation probe
verifies removal of both its parent and child process. Image-import completion
also triggers filesystem discard before volume expansion.

The full repetition clears the disposable destination's six containers, five
volumes, three networks and four images. A new empty-daemon observation precedes
re-import. The original reference remains independently monitored throughout.

## Identity routing across reboot

The reboot drill exposes a stale provider route. Docker assigns Keycloak a
new IP address while the persisted relay still targets its previous address.
The saved configuration and inspected container reproduce the mismatch.

The new `scripts/reference_identity_relay.py` checks the ownership and network
of both identity containers before starting them. It resolves the running
provider endpoint and atomically refreshes the existing relay command while
preserving the unit's other settings. The application startup driver invokes
this helper. Relay ordering and restart propagation bind it to that driver.
The repair is installed on both the recovered guest and active reference.
The recovered guest then reboots successfully, its provider address changes,
and the relay follows it. All five required services and six containers start
automatically. HTTPS discovery readiness precedes the post-boot authentication
and browser checks. The helper and evidence checker pass eleven targeted test
methods on Windows and native Ubuntu.

Recovery of older observer code requires this startup repair before enabling
the provider relay. Retain the current helper, driver invocation and ordering
drop-in with the operator recovery kit. The active deployment descriptor is the
source of the current identity container and network names.

## Evidence and remaining work

Restricted run files are under
`artifacts/m4-fresh-os-recovery-20261117`. The first attempt is retained in
`attempt-1`. Phase records identify the corrected repetition. The public
`scripts/check-clean-destination-evidence.py` checks both recovery scopes and
rejects optimized Python execution that disables assertions. Its regression
cases cover shared state, reused images, missing transfers, incorrect native
data, weak authentication, TLS bypass and unsupported physical-host claims.

Human phone verification and clean retirement of the disposable destination
pass. Diagnostics and startup configuration are preserved. The startup repair
supplement is encrypted, its decrypted bytes match the expected hash and the
existing restore entry point verifies its manifest. Off-PC upload, downloaded
file hashes and restore verification now pass.
[PC/network/logon recovery qualification](M4-PC-RECOVERY.md) remains open. The selected deployment also needs workload-bound capacity, operator
reviews, independent security review and a continuously available 30-day pilot.
[Current pilot-entry gates](M4-PILOT-ENTRY-REVIEW.md).
