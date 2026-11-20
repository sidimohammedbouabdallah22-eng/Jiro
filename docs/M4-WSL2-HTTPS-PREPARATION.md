# HTTPS and identity replay preparation on WSL2

20 November 2026. The owned WSL2 lab now contains a separate Dolibarr,
PrestaShop, Keycloak and Jiro replica with the current reference policy,
authorization files and TLS assets. This prepares the next capacity replay
after the [HTTP fixture endurance pass](M4-WSL2-ENDURANCE.md).

## Restored subject and checks

The verified retained cold baseline is restored into separate application and
database volumes. Bulk image and document-volume members are streamed through
named pipes without staging duplicate bulk archives. The four-CPU/four-GiB
service-slice boundary is retained. A subsequent live overlay captures current
configuration and accounts, the administration audit, TLS and OIDC assets, and
transactional logical snapshots of all three application/identity databases.
Each logical database snapshot roundtrips byte-for-byte before application
startup. Policy, accounts and audit bytes also match the overlay before startup.

The overlay is **not a coordinated recovery backup**. Its source services remain
running, its database snapshots are separate transactions, and the source
collector holds an exclusive SQLite lock. An initial live SQLite read is
terminated without stopping that collector. Security-event and collector stores
therefore retain the verified cold baseline. This starting-state difference is
explicit; this preparation does not claim an identical copy of current event
history or a new current-state disaster-recovery qualification.

The current human administrator remains enabled with MFA and the administrator
role. The phone factor is preserved as account-state bytes; a new human phone
sign-in is not exercised. Automated protocol verification instead demonstrates
the existing lab identity's MFA-backed OIDC login and application scope.

The restored checks pass:

- Verified management HTTPS, healthy management API and both business canaries.
- Required administrator MFA, OIDC discovery and assured scoped SSO.
- Rejection of an incorrect TLS hostname, an untrusted CA and the retained
  revoked automation token.
- A public signing-key-set fingerprint matching the live source.

The server SHA-256 remains
20641e4d1f917aed34d0bd69eadbf07c1c82c6c883c0821284855c5b0c0320fb;
policy SHA-256 remains
350bfacd8af355feea251539f7f831db5d4e9df669c548b46a79469508f58a94.

## Lifecycle fixes and bounded evidence

The first staging attempt loses the WSL session during transfer. The resumed
runner holds an explicit WSL keepalive and an exclusive owned-lab lease through
cleanup. Initial failure evidence is retained.

WSL regenerates its hosts file at restart, removing the private console,
identity and application names. The replay startup now refreshes those exact
loopback names. The public loopback_hosts helper is idempotent and rejects
conflicting addresses. A protocol retry also fixes a readiness race by waiting
for verified Keycloak discovery after container startup. The corrected checks
pass after a separate owned-distro restart.

The public reference_replay_overlay helper validates the narrow capture before
use. It rejects altered, missing, duplicate, linked, unexpected or oversized
members, ambiguous JSON, unsupported scope claims and live security SQLite
members. It checks the account-state hash and capture interval. It does not
extract files or execute SQL. Twelve tests cover the archive and loopback-name
guards. Capture archives contain credentials and remain restricted local inputs.

Restricted evidence is under artifacts/m4-wsl-https-20261120, including the
initial failures, baseline transfer checks, current overlay manifest, database
roundtrip results, protocol results, source signing-key fingerprint and final
review. Owned services and containers are stopped, the distro is terminated
and the lease released. Approximately 22 GiB remains free. No new VM disk is
created. The separate functional reference remains healthy.

## Remaining gate

No capacity workload is run on this replica yet. The original reference profile
assumes four visible guest CPUs and uses guest-wide CPU sampling. WSL exposes
more host CPUs while limiting the lab through its service slice. Before replay,
adapt the profile guard and sampler to verify that slice and account for all
relevant processes and containers within it. Do not reuse a guest-wide CPU
percentage as the four-CPU lab's utilization.

Next implement and test that cgroup-aware accounting, then run the original
HTTPS baseline/separate-source/shared-source workload with checksum uploads and
exact event accounting. The original uncertain acknowledgement, deployment
capacity qualification, M4 and business-pilot entry remain open.
