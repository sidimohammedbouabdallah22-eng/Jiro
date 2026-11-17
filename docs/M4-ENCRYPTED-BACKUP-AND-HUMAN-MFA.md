# M4 encrypted backup and human MFA qualification

17 November 2026. This reference part passes. M4 and business-pilot entry remain
open. Qualification targets the retention-index candidate. Local monitoring
is healthy and both alert outboxes
are empty at completion.

## Human administrator recovery

The maintainer enrolls Google Authenticator on a separate named administrator
using a private human-operated helper and the existing Jiro APIs. The SSH bridge
checks the existing host key and the upstream HTTPS chain. Passwords and phone
codes are entered locally. Setup secrets are presented in the local QR view.

Jiro rejects password-only login. Fresh phone sign-in grants strong administrator
authentication. Supplying the independently held bootstrap credential resets
the factor and revokes the previous session while deployment MFA stays enforced.
The interrupted replacement enrollment resumes after reopening the helper.
Replacement phone enrollment and a fresh sign-in pass. The live account remains
enabled with MFA. Recovery custody is a maintainer attestation supported by the
credential exercise. Organizational approval and independent review remain open.
Eight private helper guard tests pass.

## Independent encrypted backup storage

The maintainer reports 5.21 GB used out of 400 GB in Drive. Browser automation
failed during quota inspection, so that quota is user-reported. A newly created
backup folder and uploaded objects have owner-only permission observations.
The backup key is held separately from the Drive recovery kit.

The existing 1,439,106,249-byte coordinated checkpoint is encrypted with installed
GnuPG 2.4.9, AES256, integrity protection and a randomly generated 256-bit-entropy
passphrase. Full streamed decryption matches the original checkpoint digest.
Verification rejects a wrong key, modified/truncated ciphertext and a wrong
expected digest.

The connector exposes a 512-MiB file limit and an intermediate 100-MiB transfer
limit. Eighteen encrypted parts of at most 80 MiB accommodate both. Each part is
downloaded again and its exact bytes and SHA-256 match its manifest entry.
The manifest, restore tool and instructions also pass byte-for-byte readback.
Intermittent connector DNS failures recover through bounded retries and checking
for an existing remote object before repeating an upload.

## Post-enrollment state

The business checkpoint predates human phone enrollment. A later native Jiro
checkpoint preserves current accounts, factor state, credential, audit, events,
collector state, exact binary and current TLS/client assets. The gateway and
collector close for 2.6 seconds for native backup/verify/restore.
Restored account bytes match the source and the human factor is enabled.
Both services restart. The roughly 19-MB supplement is encrypted and verified
through local decryption and a full Drive readback.

These are two dated recovery points. The supplement covers Jiro state. The
earlier coordinated checkpoint supplies business databases, application volumes
and provider state. A clean-destination combined restoration remains open.

## Qualified restore executable

The original cold checkpoint includes the server binary. Its standalone native
restore CLI was outside that checkpoint. The recovery kit now preserves the
exact qualified Linux amd64 package in a separate encrypted object and manifest.
The package SHA-256 is `29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9`.
Its CLI SHA-256 matches the executable used for the post-phone native restore.
The package decrypts to its expected bytes locally and passes Drive readback.

## Restore tooling and disk use

The Drive kit includes a standalone Python/GnuPG restore tool. It checks ordered
parts, combined ciphertext, GnuPG integrity, decrypted length and checkpoint
digest. Verification streams plaintext into hashing. Publishing a decrypted
archive requires an explicit new output path. Failed output stays incomplete.
Nine fixture/guard checks pass, including Windows key-file line endings,
modified/missing/truncated parts and existing-output preservation. The actual
post-phone supplement also passes this tool's verification path.

MSYS path handling and Windows key-file newline handling were corrected during
wrapper qualification. The temporary 1.44-GB encrypted base copy is reclaimed
after all remote part hashes pass. The original local cold checkpoint remains preserved. Final free space is
approximately 7.5 GiB on Windows and 6.7 GiB in the guest.
Application volumes are reused. The later native checkpoint adds small state
copies and a compressed supplement.

Private evidence is under `artifacts/m4-encrypted-backup-20261117`. Keep that
directory private because it also contains local recovery handoff records.
This is a qualified snapshot workflow. Ongoing cloud scheduling and retention
policy remain operational work.

## Next M4 work

Prepare a checked storage budget and clean-destination combined restore using
the business baseline and post-phone supplement. Retrieve the key from independent
custody during that exercise. Qualify the restored human authentication state,
then physical host/network/logon recovery and the selected
capacity profile. Host stability, deployment-bound reviews, independent security
review and the thirty-day business pilot remain open. Intermittent desktop
observation continues in lab mode.

[Updated entry review](M4-PILOT-ENTRY-REVIEW.md).
