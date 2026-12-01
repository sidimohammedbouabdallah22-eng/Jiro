# Compare policies before applying changes

Use offline replay to check how Jiro would handle a known set of requests
under an active policy and an unsaved draft. Use the `waf-admin` binary
from the same build as the gateway. Replay runs locally without a listener
or upstream connection and leaves the live policy and event journal alone.

## Start from a security event

Open a blocked or detected request in **Security events**. For an eligible
match, choose the detection rule and field, then select **Draft scoped
exception**. Jiro pre-fills the application, exact decoded path, method,
rule ID and field. If the engine logged only the combined argument
collection, confirm whether the field came from the query or body.
Enter the owner and the reason this workflow is legitimate. **Add to
draft** retains the event ID and its policy revision in the exception's
reason. The draft remains unsaved until explicitly applied.

The action is limited to current-revision events with phase-2 detection
matches and usable argument fields. For an earlier revision, reproduce
the legitimate workflow on the current policy in staging. An existing
unsaved draft for another application must be resolved before switching.

## Run replay

1. In **System**, select **Export active configuration** to save the baseline.
2. Edit the relevant application or rule and select **Export draft** from the
   policy controls. Keep the draft unsaved while you review it.
3. Create a file called `fixtures.json` with representative, sanitized
   requests. Give each case a short ID and, where known, an expected
   decision. Include ordinary workflows and requests that should remain
   blocked after the change.

```json
{
  "version": 1,
  "fixtures": [
    {
      "id": "catalog-search",
      "host": "shop.example.test",
      "method": "POST",
      "target": "/catalog",
      "headers": {"Content-Type": ["application/x-www-form-urlencoded"]},
      "body": "category=office",
      "expected": "allowed",
      "response": {
        "status": 200,
        "headers": {"Content-Type": ["text/plain"]},
        "body": "Catalog results"
      }
    },
    {
      "id": "private-page",
      "host": "shop.example.test",
      "method": "GET",
      "target": "/private",
      "expected": "blocked"
    }
  ]
}
```

Replace the example hostname and paths to match the intended policy. Use
synthetic values in the request target, request body and response body.
Keep real credentials, session cookies, payment data and customer records
out of the fixture. The permitted headers are `Accept`,
`Accept-Language`, `Content-Type` and `User-Agent`. The corpus accepts up
to 64 fixtures, 1 MiB of JSON and 64 KiB per request or response body.
An omitted response uses an empty synthetic HTTP 204.

```sh
waf-admin policy-replay \
  -baseline openwaf-policy.json \
  -candidate jiro-draft-revision-1.json \
  -corpus fixtures.json > replay.json
```

Use the revision in the actual download filename. Replay rejects a draft
whose base revision differs from the baseline. The report binds results to
both policy hashes, the Coraza build, the embedded CRS digest and the exact
fixture file. Each changed case shows its action, status, interrupting rule
or path access rule, and logged rule IDs with their inspection phases.
The report omits supplied targets, bodies and header values.

## Review the diff and report

Select **Review draft** from the policy controls to see setting differences,
including the exact exception scope. Attach `replay.json` to inspect the
decisions, rule IDs, labeled outcome counts and coverage gaps. The console
checks that the report identifies the active policy, the open draft and the
current engine and CRS. Export and replay again if either policy has changed.
The fixture observations and corpus digest come from the attached file.
Treat them as operator-supplied evidence and keep the original fixture file
and report together for review. Jiro records the fingerprint check in the
administration audit.

Deployment-wide operators and administrators can attach replay reports.

## Approve and activate

1. Sign in with a named administrator account. Attach the matching replay
   report and review the policy diff, decision changes and coverage.
2. Enter the approval reason, confirm the review and select **Approve and
   stage**. Jiro saves the approved deployment policy and records its
   approval, the base revision and the report hash. Live traffic continues
   under the active revision.
3. Select **View staged policy**, or open **System → Staged policy** later.
   Check the approver, report hash and exact changes. Enter an activation
   reason and confirm activation. Jiro rechecks the approval, the current
   policy revision, the approver's account and the engine before applying
   the exact staged draft as a new revision.
4. Verify the live workflow. If you need to revert, select **Review previous
   revision** immediately after activation, or open the preceding revision
   in **Policy history**. Review the diff, enter a rollback reason and select
   **Restore as new revision**.

The deployment has one staged policy. Approving a replacement identifies
the currently staged item before replacing it. An intervening policy change,
engine change or modification to the approving account invalidates a stage.
The same named administrator may approve and activate, or a second named
administrator may activate. The existing direct policy save remains available.

Staged approvals survive a normal server restart. Recovery packages cover
committed policy and audit history. If recovering onto another host,
reload the recovered active policy and approve any pending draft again.
Keep the exported draft, fixture file and replay report as review records.

Review the candidate's labeled false refusals and false permits, then
inspect cases marked inconclusive. An upstream 404 can mean Jiro allowed
the request. An unrouted request or an inspection error is inconclusive.
The command exits successfully when it produces a report, including when
that report contains regressions.

Replay covers path access, request limits, request inspection, and the
response inspection enabled by each policy. It uses a fixed test client
address and skips live TLS, trusted-proxy behavior, temporary blocks, rate
limits, concurrency and upstream health. Policies that require external
inspection operators are refused. Use staging to verify browser workflows
and real backend behavior. [Policy publication and rollback](POLICY-PUBLICATION.md)

## Dolibarr and PrestaShop staging result

The Linux amd64 qualification ran the packaged gateway in Ubuntu WSL2
against restored Dolibarr and PrestaShop lab instances. The fixture
deliberately refused an ordinary search for a seeded storefront product.
The recorded event supplied the exact method, path, query field and
matching rule for the reviewed draft.

| Check | Baseline | Staged and restarted | Activated | Rolled back |
| --- | --- | --- | --- | --- |
| Exact PrestaShop product search | 403 | 403 | 200 with the expected product | 403 |
| Same input on a different path or method | 403 | 403 | 403 | 403 |
| Normal storefront search and home | 200 | 200 | 200 | 200 |
| Dolibarr login page, same query field and authenticated customer read | 200 | 200 | 200 | 200 |

All 40 live checks matched their expected outcomes across five phases.
Of seven offline fixtures, the draft changed one decision and corrected
the seeded false refusal. The authenticated ERP read ran live using a lab
credential kept outside the replay file. Activation preserved the Dolibarr
policy, and rollback restored the original application policies as revision
3. Approval, activation and rollback were recorded in the administration
journal.

The tested package SHA-256 is
`379205084e776e9b4c47290af031eea2f443cc723ee2366bfb1c668ac1fdd87a`.
The [qualification runner](../scripts/qualify-business-policy-review.py)
accepts an existing lab cohort and writes status and digest evidence.
These checks cover representative read workflows and one controlled tuning
case. Independent operator trials remain open.
