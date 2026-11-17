# Clean-destination recovery of the business baseline and phone MFA

17 November 2026. The recovery passes on separate directories, Docker networks
and volumes in the existing Ubuntu reference VM. This uses its one-vCPU/four-GiB
functional profile and existing images verified by their pinned IDs. Fresh-host
and fresh-OS qualification remain open. M4 and business-pilot entry remain open.

## Recovery sources and data integrity

The business input is the preserved local copy of the coordinated checkpoint
previously verified against the encrypted Drive backup. The encrypted post-phone
supplement is decrypted directly into the guest. Cached images avoid another
image archive staging copy. The exact qualified runtime package has SHA-256
`29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9`.

All three database schema and row dumps match the business checkpoint before
application startup. Both ERP volume inventories match contents, ownership and
modes, covering 6,813 entries and approximately 4.8 GB. Mutable source and
restored container IDs, volume names and networks are disjoint.

The baseline Jiro backup is verified and restored first. The later native
checkpoint supplies the final policy, accounts, audit, events, collector,
credential and server files. Every native file digest matches before activation.
The enabled human administrator retains account version 52 and its enrolled
factor. TLS/client asset paths are relocated into the restored destination.

## Identity, application and service checks

Twenty-one recovery checks pass. The older baseline bootstrap credential and
the previously revoked automation token reject. The current recovery credential
is preserved. Keycloak retains the rotated signing key, and assured SSO retains
the single-application viewer scope. Both business canaries pass.

Two browser phases pass with HTTPS verification enabled. They cover CA trust,
wrong-hostname rejection, scoped SSO, local MFA, password-only denial, secure
cookies and logout revocation. The service runs as its non-root identity with
capabilities removed, filesystem confinement and finite memory/task/file limits.
The startup driver restarts the restored cohort and gateway successfully.

The maintainer retrieves the saved backup key from independent custody and
successfully decrypts the post-phone recovery point. Custody is a maintainer
attestation supported by the cryptographic check. A fresh password/phone-code
sign-in succeeds on the restored process, whose PID and executable path match
the service observation. Password-only sign-in rejects and MFA remains enforced.

The controlled application maintenance interval is 430.3 seconds.
The ongoing lab observer retains the interruption and recovery. Sampling and
both watchdogs are healthy at completion and both alert outboxes are empty.
The deployment continues in `lab_observation` mode.

## Storage fixes and reclamation

The VM disk had discard disabled. A graceful shutdown and cold start enable
VirtualBox discard and the nonrotational hint on the existing owned medium.
Guest TRIM reclaims approximately 5.3 GiB on Windows before recovery allocation.
The host monitor is paused during that bounded hardware change and restarted.

Ninety-five small baseline members are staged. The 304.6-MB compressed ERP
upload member streams through a named FIFO directly into its new volume.
Inventories are computed from streaming Docker output. This avoids another
large upload archive copy. A host-space floor guards the transfer.

After successful automated recovery, eight obsolete stopped containers and four
volumes from the earliest business cohort are retired. The preserved legacy
checkpoint hash is rechecked first. The immediate six-container source cohort
remains stopped as the rollback target. Local and encrypted off-PC checkpoints
remain available. Synchronizing freed extents before the final TRIM allows
additional host-space reclamation.

Final free space is approximately 12.3 GiB on Windows
and 6.1 GiB in the guest. Historical baseline inputs,
restored state and bounded evidence occupy the remaining recovery workspace.

## Evidence and remaining work

Private captures are under `artifacts/m4-clean-destination-20261117`.
The bounded checker validates source/destination separation, both recovery
points, database and volume identities, browser trust/roles, service confinement,
the restored human sign-in, independent-key exercise and monitoring integrity.
Its valid fixture and nineteen altered-claim cases pass on Windows and Linux.
Local-root observations retain the trust limits of the deployment preflight.
Independent security review remains open.

```sh
python scripts/check-clean-destination-evidence.py PRIVATE_EVIDENCE_JSON
python -m unittest discover -s scripts -p test_clean_destination_evidence.py
```

The recovery harness now selects this run's actual source cohort for repeat
qualification. Its original business snapshot refers to an earlier cohort that
can be retired after recovery.

Next, qualify recovery on a fresh OS/host with a checked storage budget. Physical
PC power/network/logon recovery, the retained platform failures, selected-profile
capacity, deployment-specific reviews and the reviewed business pilot remain open.

[Current pilot-entry review](M4-PILOT-ENTRY-REVIEW.md).
