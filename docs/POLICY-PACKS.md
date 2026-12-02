# Signed policy pack preview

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
Approval and activation use the existing reviewed-draft workflow. The
console pre-fills the approval reason with the pack digest so you can
keep it with your reason. Keep the signed pack, original replay corpus,
and report as review artifacts. The preview has no installed pack
registry. An approved pack becomes ordinary application policy, so
replacement or removal needs a new reviewed draft or a history rollback.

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
