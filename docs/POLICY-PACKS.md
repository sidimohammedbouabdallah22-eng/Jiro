# Signed policy packs

A format-1 policy pack proposes typed path denies for one named application
in a hostname-routed deployment. It declares the `path-access:deny`
permission and exact Coraza and CRS dependencies. Jiro verifies the
Ed25519 signature with a public key the operator supplies independently.
Obtain the public key or verify its fingerprint through your trusted
publisher channel before using it.

Format 1 accepts 1–8 deny rules. Jiro assigns IDs such as
`pack_prestashop-preview_staff-preview` and refuses existing rule IDs and
overlapping path/method combinations. Packs contain declarative fields.
They leave the upstream, CRS rules and exceptions, and other applications
as they were. Adding the first path rule also enables Jiro's canonical
path checks for that application. Include representative paths and
methods in replay before activating a pack draft.

## Preview and review

1. Open **Review draft → Preview a signed policy pack**. Choose the
   signed pack, its trusted public key and the intended application.
2. Select **Verify and preview pack**. Check the permission, dependencies,
   signer fingerprint and exact policy diff. The draft starts from the active
   revision. Existing unsaved editor changes stay in the editor.
3. Export the active configuration from **System** and use **Download pack
   draft** in the preview. Run replay against your sanitized fixture corpus.
   Reopen the same pack preview if needed, then attach the report.
4. A named administrator can approve and stage the reviewed draft.
   Verify the live application after activation. To revert, use the
   preceding revision in **Policy history**.

Verification records the pack digest in the administration journal.
Jiro also records the operation and candidate fingerprint. Approval
and activation check that the exact candidate matches the recorded
draft. The console pre-fills the approval reason with the pack digest.
Keep the signed pack, original replay corpus and report as review artifacts.

## Upgrade, disable and recover

**Review draft → Preview a signed policy pack** shows each installed
pack's application, ID, version and enabled state. Hover over the row
label to see its signing-key fingerprint.

- To upgrade, preview the higher-version signed pack with the same ID,
  application and signing key. Activation replaces that pack's old
  rules with the new ones. Replay paths covered by both versions.
- To disable, select **Review disable** next to the pack. Download the
  draft and replay it against the active policy. Approval and activation
  follow the same steps. Include cases that previously depended on the
  disabled rules. The version remains visible in the inventory.
- To re-enable, preview the exact signed file for the disabled version.
  Apply it through replay, approval and activation. A higher-version
  upgrade also enables the replacement.
- To roll back, restore the appropriate revision in **Policy history**.
  Rollback restores the entire revision, including other policy changes,
  pack versions and their enabled states.

Packs from the earlier preview may already have been copied into
ordinary path access rules. Review those rules before adopting the
tracked pack because duplicated or overlapping rules fail validation.

The gateway checks an enabled pack's exact engine and CRS dependencies
when activating a policy or loading it at startup. Use the upgrade
check before changing Coraza, CRS or the Jiro binary. A disabled pack
permits the active policy to load without its dependencies. A
historical revision with that pack still enabled requires a compatible
binary for rollback or full history compilation. Both active and
historical pack data require a pack-aware Jiro binary.

[Offline replay, approval and rollback](POLICY-REPLAY.md)

## Command-line use

Inspect the signed file against the public key you already trust:

```sh
waf-admin policy-pack inspect -pack storefront.pack.json -trust-key publisher.pem
waf-admin policy-pack draft -pack storefront.pack.json -trust-key publisher.pem \
  -application prestashop -baseline openwaf-policy.json > pack-draft.json
waf-admin policy-replay -baseline openwaf-policy.json -candidate pack-draft.json \
  -corpus examples/policy-packs/prestashop-preview.fixtures.json > replay.json
```

To stage a CLI-generated install or upgrade draft, open the same signed
pack in the console against the same active revision. The console
obtains the journal record needed for approval. Attach the replay report
after previewing the pack.

The included PrestaShop example targets the fictional `/staff-preview`
route in a test storefront. The fixture assumes application ID
`prestashop` and hostname `shop.example.test`, plus a separate ERP at
`erp.example.test`. Adapt the fixture set to the actual deployment before
independent testing.

## Sign an example for your lab

The repository provides the unsigned manifest and sanitized fixture
set. Publishers sign a manifest with their private key and distribute
the public key through their trusted channel. For a disposable test
run, create a dedicated key pair in a private directory:

```sh
umask 077
openssl genpkey -algorithm ED25519 -out lab-publisher.key
openssl pkey -in lab-publisher.key -pubout -out lab-publisher.pem
waf-admin policy-pack compatibility
waf-admin policy-pack sign \
  -manifest examples/policy-packs/prestashop-preview.manifest.json \
  -key lab-publisher.key > storefront.pack.json
```

Use the compatibility output to update the manifest when developing a
new release. The signed envelope contains the canonical manifest and
signature. Keep the private key in the publisher's custody.
