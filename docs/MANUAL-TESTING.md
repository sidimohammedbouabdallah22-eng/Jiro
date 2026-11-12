# Manual testing workspace

**Deferred by the maintainer.** Personal manual testing starts when the WAF is
ready, after the agreed readiness gates. The earlier workspace is stopped.
These procedures are retained for that later stage and are outside the current
M4 execution queue. Do not start the lab as part of the present qualification.

At the agreed readiness stage, this workspace supports console and application
checks. It uses the current Windows Jiro executable, a new local policy/event database, and
retained Dolibarr/PrestaShop recovery copies in the owned WSL lab. It holds the
lab's exclusive lease, so automated business qualification cannot overlap.
Changes to the copies do not change benchmark source databases. They do change
the live copies, which are deliberately reserved for manual use.

## Open the lab

From the project directory, run:

```powershell
python scripts/manual-business-lab.py status
python scripts/manual-business-lab.py open
```

The private start page provides the console, application links and local test
credentials. Use its dedicated Chrome/Edge window. It maps the two application
names to loopback without changing Windows hosts or DNS settings. The profile
disables normal proxies and DNS resolution of other names. The console itself
also uses a loopback address. Keep these test credentials local.

The running session stops automatically after two hours. Stop early with:

```powershell
python scripts/manual-business-lab.py stop
```

Wait until `status` reports `stopped`. Configuration, accounts, event storage,
audit journal and browser profile stay in the session directory. Resume the same
session with:

```powershell
python scripts/manual-business-lab.py start --open-browser
```

The first creation additionally requires `--server`, `--donor-report` and
`--wsl-fixture` pointing to the reviewed executable, a completed owned business
recovery report and its owned WSL fixture. `--new-session` explicitly creates
fresh Jiro state instead of resuming. It reuses the manual application copies.

## First hour checklist

1. **Sign in and inspect.** Copy the console token from the start page. Verify
   that both applications appear and are enforcing. Inspect the policy, CRS
   version, limits, event table and configuration history.
2. **Ordinary traffic.** Browse the storefront, search products, open a product,
   log in to Dolibarr, inspect contacts and invoices, and upload a test document.
   Use the small CSV provided by the start page and synthetic information. The
   initial request-body limit is 1 MiB, including multipart overhead. Larger
   uploads may correctly receive 413 until you deliberately change that policy.
   Note any unexpected refusal before changing rules.
3. **Known attack.** Append `/?q=%3Cscript%3Ealert(1)%3C/script%3E` to either
   application origin. Expect a 403 and a real blocked security event. Review its
   application, rule IDs and reason in the console. Repeat on the other app.
4. **Configuration isolation.** Save one application's mode as detection-only,
   with a reason. Repeat the same query. Check the event action and backend
   response. The other application must still block. Restore enforcing mode.
5. **False positives.** Try a normal apostrophe in a customer name, accented text,
   punctuation in search and a normal upload. If something is blocked, record
   method, path, rule ID and expected behavior. Review the event before making
   a narrowly scoped exception. Recheck the original attack afterward.
6. **History and rollback.** Make one reversible policy change, inspect the
   recorded revision and roll back. Confirm the application behavior returns.
7. **Persistence.** Stop and resume the lab. Confirm the selected policy revision
   and previous events remain. The initial policy is retained separately as
   `initial-policy.json` for comparison.
8. **Accounts and MFA.** After the basic checks, create a separate local account
   and test its role. Retain the bootstrap token before enabling MFA. Follow
   [authentication](M3-AUTHENTICATION.md) and [recovery](M3-AUTHORIZATION.md).

For each finding, record the session directory, application, URL/path, action,
expected result, actual result and event ID. Screenshots should hide credentials
and authenticator codes. Configuration experiments are manual observations,
not automated qualification passes.

## M4 boundaries

This is functional testing over local HTTP. It does not qualify production TLS,
remote administration, a real identity provider, external alert delivery or
capacity. Do not run load generators while using the manual lab. Operator
feedback now joins the remaining exact-build fresh-host recovery, independent
review and 30-day business-pilot gates.
