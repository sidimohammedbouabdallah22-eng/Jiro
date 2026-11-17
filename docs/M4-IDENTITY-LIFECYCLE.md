# Identity lifecycle on the persistent business reference

17 November 2026. This qualification follows the
[reference identity recovery](M4-REFERENCE-IDENTITY-RECOVERY.md) on the same
private-CA Jiro, Keycloak, Dolibarr and PrestaShop deployment. The existing
one-vCPU/four-GiB allocation retains its low-rate functional scope.

## Signing-key rotation

A new RS256 provider component takes signing priority. A real authorization-code
exchange with PKCE and provider TOTP captures a signed identity token before
rotation and another after rotation. Their key identifiers differ. The separate
checker validates both signatures with OpenSSL and checks issuer, subject,
audience, nonce, assurance and issuance/expiry claims against their capture time.
Captured tokens and provider database dumps remain private.

The gateway first authenticates against the previous key, then accepts a new-key
SSO login while its original process remains running. Service observations bind
both phases to the same executable, process start and host boot. The existing
gateway session also remains usable during rotation.

The new signing key stays active. The previous public verification key remains
available for rollover. Provider restart preserves the new active key, and fresh
SSO passes after restart. The private evidence includes a current schema/data
checkpoint for subsequent coordinated recovery qualification.

## Account and session revocation

- The SSO viewer and the monitoring-only automation token reject account changes.
- Removing the local issuer/subject binding invalidates an existing SSO session
  and blocks a fresh login. Restoring the binding leaves the retired session
  invalid.
- Disabling the local account invalidates two established sessions and blocks
  fresh SSO. Disabled state survives a gateway restart. Re-enabling the account
  leaves the retired cookies invalid.
- Disabling the provider user blocks fresh provider login. The previously issued
  gateway session remains usable within its lifetime. A deliberately short
  provider token bounds a test session to thirty seconds. Explicit replay of its
  expired cookie rejects at the server.
- Local account revocation also invalidates an established longer-lived session
  while the provider user is disabled. Local administrator MFA remains usable.

Provider-side disablement requires local revocation or session expiry to end
existing Jiro sessions. Operators must include that local action when immediate
termination is required. Human operator procedures remain a pilot-entry gate.

The provider user's enabled state, original token lifetime, local viewer role,
application grant and subject binding are restored after the fault tests.
Required local administrator MFA remains enabled. Real browser phases cover
post-rotation SSO, local MFA while the provider user is disabled and final SSO.
Business/database canaries and the existing observer continue on the deployment.

## Evidence

Restricted local evidence lives under `artifacts/m4-identity-lifecycle-20261117`.
The checker verifies capture hashes, signed tokens, unchanged warm gateway
identity, browser trust/session boundaries, restored account/provider settings
and the complete administration audit chain through the lifecycle delta. Account
mutations use the strong local administrator session and have durable audit
records. Earlier reference-recovery evidence remains preserved.

Windows and native Linux verification pass all 26 lifecycle checks, three browser
phases, two signed-token checks and 136 new audit records. Seventeen altered or
overstated evidence cases reject. Eight checker regression tests pass on each
platform, including Go-compatible audit escaping, incomplete append/sequence
rejection, unsigned-token refusal and the optimized-Python guard. The captured
file set is under one MiB. Existing engine, provider and browser images are reused.

```sh
python scripts/check-reference-identity-lifecycle.py PRIVATE_RESULT_JSON
```

These captures document automated lab authenticators and local root observations.
Human factor custody, organizational deployment review, selected-profile capacity,
physical host recovery, the retained VirtualBox firmware issue, independent
security review and thirty reviewed business-pilot days remain open.

The next M4 step is coordinated checkpoint/restore qualification using the
rotated provider keys and current authorization state, followed by the updated
pilot-entry review. Intermittent PC uptime remains acceptable for development.
