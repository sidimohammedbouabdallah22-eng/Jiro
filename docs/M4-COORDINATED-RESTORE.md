# Coordinated recovery of the current reference deployment

17 November 2026. A cold checkpoint and restore now pass on the existing Ubuntu
reference VM with Jiro, Keycloak, Dolibarr and PrestaShop. The checkpoint includes
the rotated signing key and current local authorization state. The engine and
policy remain pinned to the previously qualified package.

## Recovery point and restored state

The gateway and collector close before capture, and both business applications
and Keycloak stop before the three databases are dumped. The source containers
remain stopped and retained. Application image snapshots, database dumps, upload
archives, TLS/client assets, automated recovery factors, service definitions and
observer configuration are captured with a hashed manifest.

Restoration uses separate database and upload volumes. All three schema and row
dumps match before application/provider startup. The two Dolibarr volume
inventories match file contents, ownership and modes, covering approximately
4.8 GB of retained upload data. Jiro's policy, accounts, administration journal,
events and collector database match checkpoint bytes before activation.

The running deployment uses replacement state and TLS/authentication asset paths.
Strong SSO, the single-application viewer grant and local administrator MFA pass.
An identity token signed with the rotated key verifies independently. A scoped
token issued and revoked before checkpoint remains rejected after restoration.
The restored bootstrap credential rotates and its predecessor rejects.

The business startup driver reads the new container mapping. Its restart check
initially stopped dependent Jiro services. The recovery tooling now restarts the
driver, collector and gateway together and waits for management/application
readiness. The corrected repeat passes and the initial diagnostics are retained.

The planned cold-maintenance interval was 875.8 seconds. The independent observer
records the interruption and its existing alert queues continue. This remains
`lab_observation`. Continuous business-pilot credit requires a reviewed window.

## Evidence and storage

Restricted evidence lives under `artifacts/m4-coordinated-restore-20261117`.
Seventeen recovery checks, two real-browser phases and the rotated-key signature
check pass. Windows verifies all 97 members of the complete checkpoint archive.
Windows and Linux proof verification pass and reject 13 altered or overstated
cases, including revived token metadata and shared source/restore volumes.
Eight streaming-verifier regression tests pass on each platform.

```sh
python scripts/check-coordinated-reference-restore.py PRIVATE_RESULT_JSON \
  --checkpoint-archive PRIVATE_CHECKPOINT_ARCHIVE
python -m unittest discover -s scripts -p test_coordinated_reference_restore.py
```

An inactive 6.0-GB guest checkpoint was moved to a restricted Windows archive,
with all 40 members verified before its guest copy was reclaimed. The new full
checkpoint is also preserved in a restricted Windows archive. Credential-bearing
backups remain plaintext local files. The verified duplicate checkpoint and
temporary volume re-exports are reclaimed from the guest. Its checkpoint locator
identifies the Windows archive, which must be staged back before reusing the
native restore path. The current runtime, source cohorts and earlier proof
captures remain preserved. Runtime helpers follow the active deployment
descriptor after cutover.

## Remaining M4 gates

This qualification covers cold recovery on the existing host. Fresh-host recovery
of this newest combined identity state, human factor custody, organizational TLS
and identity configuration, selected-profile capacity, physical host recovery,
the retained VirtualBox firmware issue and independent security review remain
open. The formal thirty-day business pilot remains pending continuous hosting.

The next step is the updated pilot-entry review using the current deployment,
with each remaining gate tied to its evidence and required operator decisions.
