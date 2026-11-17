# Identity recovery on the ERP/storefront reference

17 November 2026. The persistent local reference now includes a real Keycloak
provider alongside Jiro, Dolibarr and PrestaShop. The qualified engine and policy
remain the same. This is a private-CA, automated-authenticator lab on one vCPU
and four GiB. M4 and the business-pilot entry review remain open.

## Qualification

- Management uses `https://console.jiro.test:32818` and the provider uses
  `https://idp.jiro.test:32821`. Both listen through guest loopback paths.
- An explicit issuer/subject binding maps the provider user to a viewer account
  restricted to one actual business application. Real authorization-code SSO
  requires PKCE and assurance level 2 with provider TOTP. Provider roles cannot
  grant the local account additional privileges.
- During provider loss, the already-issued gateway session remains valid within
  its existing lifetime. After a gateway restart with the provider unavailable,
  new SSO starts reject with 503. Local administrator MFA remains usable.
- Dolibarr and PrestaShop database canaries pass during the provider outage,
  after the gateway restart and after provider recovery.
- The stopped provider database is dumped and replayed into a separate MariaDB
  volume. Schema and data dumps match byte for byte before the replacement
  provider starts. The original signing-key set is preserved.
- Provider TLS files, environment and confidential-client credential are copied
  to replacement assets. A replacement Keycloak container mounts those assets,
  and the gateway process uses the restored authentication configuration and
  client-secret path. Strong SSO and local MFA repeat successfully.
- Four final Chromium phases cover source SSO, provider outage, restored SSO and
  restored local MFA. Each checks trusted HTTPS, untrusted-CA rejection,
  wrong-host rejection, secure cookies and logout. The local phases also reject
  password-only privileged access. HTTPS-error bypass remains disabled.

The existing protocol/browser harness now accepts the actual deployment account
and application identifiers. Its original fixture defaults remain supported.
Focused regression coverage rejects an extra application in the returned scope.

## Persistent operation

The restored provider and its database have restart policies, memory and process
limits, internal Docker networks and bounded logs. Their relay is a persistent
systemd unit. The observer checks both the expected OIDC issuer and a pinned
discovery-document digest, alongside the two business canaries. Existing Telegram
delivery queues and the external health-gated heartbeat continue.

The earlier HTTPS/MFA observation database is preserved under
`observation/evidence-before-identity-20261117`. Adding identity monitoring starts
a separately identified `lab_observation` window. The archived window records a
33,424.8-second gap between samples. Intermittent PC availability is accepted for
development. Continuous business-pilot credit requires its own reviewed window.

Keep the active `identity-20261117` directory, restored identity assets and Docker
volumes. The deployment descriptor identifies their current paths. The previous
provider cohorts and certificate sources remain available for recovery.

## Evidence and remaining work

The restricted local capture is under `artifacts/m4-reference-identity-20261117`.
It contains private database dumps and client credentials. It stays outside the
public checkout. The separate checker verifies file hashes, database equality,
signing keys, source-bound browser phases, certificate names/trust, deployed
authentication paths and finite container resources. It also rejects changed
recovery evidence and promoted business-readiness claims.

Windows and native Linux evidence verification pass, rejecting 13 altered or
overstated claims each. Focused suites pass 125 Windows tests, including the 17
host-monitor tests, and 108 native Linux tests. The evidence file set is under
one MiB and the existing pinned container/browser images are reused.

```sh
python scripts/check-reference-identity-evidence.py PRIVATE_RESULT_JSON
python -m unittest discover -s scripts -p test_identity_recovery.py
```

The initial preparation attempt requested HTTPS before its trust file existed.
It stopped before any deployment change. The trust setup order was corrected.
The first outage attempt reused a provider OTP time step and stopped before the
outage began. Waiting for a fresh code corrected the harness. The successful
repeats and earlier diagnostics are retained.

The asset-recovery drill also exposed a restrictive-umask directory mode in the
owned coordinator. The gateway rejected its inaccessible authentication file.
The restored directory now explicitly sets root/openwaf ownership and mode 0750.
After correction, the gateway restarted and the strong SSO, browser, local MFA
and application checks repeated against the replacement assets.

The operator's organization, DNS/CA trust, provider and human-held authenticators
remain deployment decisions. Human recovery custody, selected-profile capacity,
the retained VirtualBox firmware issue, physical host recovery and independent
security review remain M4 gates. Thirty reviewed business-pilot days remain open.

Provider signing-key rotation and account disable/revocation now have separate
[lifecycle qualification](M4-IDENTITY-LIFECYCLE.md) on this deployment. The next
engineering step is coordinated checkpoint/restore with its current signing
keys and authorization state.
