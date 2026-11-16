# HTTPS management and administrator recovery

16 November 2026. The existing ERP/storefront reference deployment now serves
management at `https://console.jiro.test:32818` on the guest loopback interface.
It uses a named private-CA chain and enforces MFA for local administrator accounts.
Exact core package `29a27ddc...`, server `20641e4d...` and policy revision 2 are
preserved.

## Qualified behavior

- Verified HTTPS accepts the trusted management name. An untrusted CA and wrong
  hostnames reject, and cleartext management requests reject.
- Administrator enrollment revokes the earlier weak session. Password-only,
  invalid OTP and replayed OTP sign-ins reject. A valid factor creates a strong
  session with Secure, HttpOnly and SameSite Strict cookies.
- Required MFA cannot be disabled through the ordinary account operation.
  The monitoring token cannot invoke factor recovery.
- Bootstrap recovery resets a lost factor and invalidates the prior session.
  The recovery session has enrollment-only access, and the deployment MFA
  requirement persists. Re-enrollment uses a new secret. The retired factor rejects.
- Password rotation revokes the session and rejects the retired password.
  The new password and replacement factor authenticate successfully.
- Bootstrap recovery credentials rotate before backup and after restoration.
  Each replacement authenticates, and its predecessor rejects.
- A verified gateway checkpoint restores accounts, audit, event and collector
  state into new paths. Restored TLS keys, CA trust, authentication configuration
  and collector assets are activated. The audit prefix and account checkpoint
  bytes are preserved. Service identity and hardening pass all nine live checks.
- An invalid management key degrades health while the previously valid serving
  certificate remains usable. Restoring the key recovers health.
- Real Chromium checks pass before and after restoration, including trust and
  hostname rejection, password-only rejection, MFA sign-in, secure cookies and
  logout revocation. HTTPS error bypass is disabled.

The HTTP-era monitoring database and manifest are archived intact. HTTPS has a
new explicitly identified `lab_observation` window. The monitoring-only token
continues to probe both real application/database canaries through the WAF.
Alert delivery, separate watchdog supervision and the external heartbeat continue.
The active deployment descriptor identifies the restored paths for later tooling.

## Evidence verification

The protected local capture is under `artifacts/m4-management-recovery-20261116`.
It contains sensitive recovery material and remains private. The separate checker
verifies the private-CA chain and key, nine checkpoint members, restored factor
and credential relationships, browser ordering, exact source bindings and the
preserved audit prefix. The capture contains 177 audit records. It recomputes service checks and rejects
16 altered or overstated claims, including a replayed pre-restore browser capture.
Windows and native Linux verification pass.

Focused tests pass 123 cases on Windows, including 17 Windows host-runner cases,
and 106 on native Linux. The first browser-wrapper attempt needed a missing
helper dependency, and the first combined Windows test launcher needed its
multiprocessing entry guard. Both were corrected and repeated successfully.

```sh
python scripts/check-reference-management-evidence.py PRIVATE_RESULT_JSON
python -m unittest discover -s scripts -p test_reference_management.py
```

The capture must be beside the report as `management.private.tar.gz`. OpenSSL
is required for the checker's independent certificate/key validation. Optimized
Python verification is rejected. Browser cases use the already pinned runtime
and temporary per-run trust profiles.

## Remaining M4 work

This qualification uses a private CA and a root-protected automated lab factor.
Human factor custody and organizational recovery approval remain open. The
bootstrap credential is the separate privileged recovery path. The private
checkpoint contains unencrypted credentials and factors with restricted local
permissions.

The one-vCPU/four-GiB observation retains its functional reference scope.
Selected-profile capacity and uninterrupted storage qualification, physical
Windows recovery, the retained VirtualBox firmware issue, independent security
review and thirty reviewed business-pilot days remain open. Identity-provider
recovery on this same ERP/storefront deployment is the next engineering part.
