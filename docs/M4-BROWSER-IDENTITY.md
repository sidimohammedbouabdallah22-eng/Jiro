# Browser TLS and administrator recovery qualification

12 November 2026 follow-up: the full browser recovery repeat also passes local
running-binary, policy and effective service-setting observations before/after
restoration. Four events and 107 audit records reconcile, eighteen invalid claims
reject, and cleanup is graceful. Platform stability and business deployment
readiness remain unqualified. [Service observations](M4-DEPLOYMENT-HOST.md).

## Scope

This rehearsal extends the named local private-CA/Keycloak protocol-client proof
with actual headless Chromium UI flows. It is automated qualification, separate
from the maintainer's deferred personal manual testing. It uses the same selected
Linux WAF package and an explicitly owned disposable Ubuntu 24.04 amd64 VM.
It does not establish production readiness or actual business deployment approval.

Four phases are required: scoped organization SSO before restoration, local
administrator recovery while the provider is stopped, organization SSO after
provider/WAF restoration, and local administrator MFA after restoration.
The browser must reject an untrusted CA and a wrong hostname, then load the
console with normal certificate validation. SSO must preserve the bound viewer
role/application assignment and deny account administration. Local recovery must
reject a password-only privileged session and accept a fresh authenticator code.
Every successful session must use a Secure/HttpOnly/SameSite=Strict cookie;
signing out must leave the identity endpoint unauthorized.

## Trust and evidence boundaries

The browser runs as the guest's unprivileged qualifier user. Each phase creates
separate temporary homes for trusted and untrusted browser launches. Only the
trusted home's NSS database receives the generated public root CA, using SSL
server trust. No Windows trust store, Windows hosts file or default browser
profile is changed. TLS error bypass options are disabled. Negative navigation
checks use isolated pages so Chromium's internal error pages cannot interfere
with positive navigation. Credential entry waits for the expected provider
origin. Private homes are removed after each phase.
[Chromium NSS certificate management](https://chromium.googlesource.com/chromium/src/+/main/docs/linux/cert_management.md).

The pinned reference uses Playwright 1.64.1, Chromium Headless Shell
156.0.8078.4/revision 1248 and Linux Node 26.8.2. The Node archive is checked
against the official release checksum. The runtime builder reproduces the
prepared inputs' hashes. The native run records the executed browser binary
hash and requires the same binary/version across phases. The preparer installs
browser dependencies only in the owned guest.
[Playwright browser installation](https://playwright.dev/docs/browsers),
[Node release checksums](https://nodejs.org/dist/v26.8.2/SHASUMS256.txt).

This is a headless functional test. It does not qualify physical authenticators,
all browsers, a browser sandbox against hostile code, deployment capacity, a
public trust chain, human alert receipt or a thirty-day business pilot.
Credentials enter the browser runner over stdin. Phase reports omit credentials,
cookie values and raw traffic. Private captures contain certificate keys,
provider SQL, accounts/MFA state and service credentials; retain them outside the
public repository with the existing restricted artifact permissions.

The independent checker binds phase reports to captured CA/runner/runtime
hashes, verifies browser identities/coverage, and retains the existing provider
schema/data/signing-key, WAF state, audit and exact security-event checks.
It rejects TLS bypass, missing outage evidence, role escalation and missing
post-restore local coverage. Historical protocol-only reports remain supported
without being relabeled as browser qualification.

## Reproduction

Install the locked dependencies with `npm ci` in `tools/ui-check`. Prepare an
owned VM using the existing qualification provisioner. The browser preparer
requires that VM to be running; the recovery runner ends with it powered off.
From the repository root:

```powershell
python scripts/prepare-browser-runtime.py --out artifacts/identity-browser-runtime
python scripts/prepare-identity-browser.py --vm <owned-vm> --runtime artifacts/identity-browser-runtime --disposable-vm
python scripts/qualify-deployment-recovery.py --vm <owned-vm> --package <selected-package> --browser --browser-runtime artifacts/identity-browser-runtime/runtime.json --disposable-vm
python scripts/check-deployment-recovery-evidence.py <new-run/result.json> --package <selected-package>
python -m unittest discover -s scripts -p test_identity_recovery.py
node tools/ui-check/identity-recovery.test.cjs
```

Both VM mutation entrypoints refuse optimized Python, which would disable their
assertion guards. Runtime preparation requires the owned prefix marker to match;
it stages verified inputs before replacing files in that prefix.

## Current outcome

`m4-deployment-recovery-cb84d347` passes all four native browser phases and
independent archive verification on the unchanged `d8414dc6` WAF package.
The functional reference is Ubuntu 24.04 amd64 / kernel 6.8.0-147-generic,
one vCPU and 4 GiB RAM. Twelve invalid claims reject, including an altered CPU
profile. Both provider database representations and signing keys match, all
four final security events match receiver bytes, and 107 administration records
reconcile. Both local and organization sign-in work after restoration. The guest
finishes powered off in its original one-vCPU configuration.

At checkpoint, both original events are pending at the sender and already
present at the receiver. Their bytes agree exactly. Restoration replays these
events safely, and the final receiver contains four unique records with an empty
outbox. The checker previously assumed pending/received IDs were disjoint;
that assumption was incorrect for at-least-once acknowledgement. It now requires
exact coverage and identical bytes in every pending and received copy, and still
rejects missing events, conflicting duplicates and final pending delivery.
Focused regressions cover this case. All 82 focused Python checks and the
browser OTP reference vectors pass. The legacy protocol-only capture still
verifies without rewriting its original evidence.

Failed attempts remain failed. `a4b23dd3` exposed a headless-only executable-path
assumption; `b9eedf2c` failed following a certificate error page. Isolated negative
pages subsequently pass normal trusted navigation. `b98a59ba` exposed a premature
provider-origin assertion before asynchronous navigation. `7064e6ff` passes
source SSO but expects provider navigation during an outage; the actual safe
behavior after gateway restart is a visible HTTP 503 discovery refusal. The
corrected browser test requires that refusal and absence of a session before
local MFA recovery.

`58e0d877` ends with a guest kernel panic while `chrome-headless` is running.
Its serial log and failed native result are retained. A separate two-vCPU
attempt, `d17ce9d9`, stalls during early boot before SSH/WAF setup and is aborted
with diagnostics preserved. The final one-vCPU functional pass does not resolve
these platform failures or establish guest endurance. Platform stability and
selected-deployment qualification remain open. No Windows hypervisor or security
settings were changed to obtain the functional pass.

The subsequent guarded run `05b13e6b` repeats all four browser phases and
independent record checks with graceful shutdown. It rejects fourteen invalid
claims, including forced or missing cleanup evidence. The one-vCPU offline
screen does not reproduce the panic; the bounded two-vCPU boot screen still
fails. [Runner safeguards and diagnostic scope](M4-PLATFORM-DIAGNOSTICS.md).

Next: deployment-readiness preflight for actual host/trust/recovery evidence,
human alert delivery and off-host supervision, followed by external review and
the reviewed pilot. The unresolved lab failures must stay visible in that
preflight. Reference browser evidence cannot close organization-specific gates.
[Roadmap](../ROADMAP.md).
