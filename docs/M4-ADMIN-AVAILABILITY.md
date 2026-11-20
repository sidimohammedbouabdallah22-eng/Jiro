# Administration availability: throttle correction and audit-capacity evidence

This corrective batch starts from source revision
620f839890fb4eea6a2376cc6e4875bec2237dbd. It addresses review S3 and reproduces
S2. It does not deploy a new executable or close M4.

## Reproduced failures

On the baseline, ten incorrect credentials for one named account deny a valid
login by another account sharing the same socket peer. Ten incorrect bootstrap
credentials also deny login using the valid bootstrap secret. Both isolation
regressions fail before the correction and pass afterward.

A separate test builds a canonical, valid hash chain near the production
32-MiB journal limit with one file sync. This keeps the experiment bounded and
avoids tens of thousands of individual fsynced requests. At 33,554,313 of
33,554,432 bytes, reachable unauthenticated API writes exhaust the journal
before request-origin validation. The observed results are:

| Operation | Result |
|---|---|
| Valid bootstrap login | 503 |
| Authenticated policy change | 503; policy revision unchanged |
| Authenticated health inspection using the bootstrap bearer | 200 |
| Normal application traffic | 200 |
| Inspection of the retained audit hash chain | Valid |

This confirms an administration availability problem, not loss of application
traffic or silent acceptance of an unaudited policy change. S2 remains open.

## Credential isolation implemented

Local credential operations share a failure budget for the same named account,
with independent source and process backstops:

- Ten failures per named account per one-minute bucket, across login, password
  change, MFA and relevant passkey credential checks.
- Sixty failures per socket-peer IP per one-minute bucket, preventing account
  rotation from bypassing the source budget.
- Three hundred failures per process window. This remains an intentional
  shared overload backstop, not a guarantee that every other user can sign in
  during a larger distributed attack.
- At most 1,024 account and source entries each, keyed by hashes. Active entries
  are not evicted to admit new identities; saturation fails closed. Expired
  state is reclaimed, and each account/source retains its own window across
  process-window resets.

The source is the actual management socket peer. Source ports are ignored,
IPv4-mapped IPv6 is normalized and untrusted forwarding headers do not create
new source buckets. Users sharing an SSH tunnel therefore share the higher
source ceiling, but ten failures for one user no longer lock every other user.
The existing two credential-verification slots and management admission bound
remain in force. Failure budgets are ephemeral and reset on restart.

Only a constant-time-verified bootstrap credential in the login body bypasses
these failure ceilings. Invalid tokens remain limited. Bounded decoding,
origin/content-type checks, management admission and durable audit intent still
apply. Tests fill the process ceiling, confirm invalid credentials receive 429,
then confirm valid bootstrap login succeeds. A closed journal still rejects
that login with 503 and creates no session. Bootstrap authority is unchanged.

Focused checks cover HTTP isolation, cross-source account limits, process and
source backstops, expiry, state bounds, peer canonicalization, no eviction and
concurrent failure recording. The existing password-change regression now
asserts same-account coupling rather than the obsolete global coupling. The
full Go suite passes on Windows. CGO is disabled on this host; these runs do not
claim race-detector or Linux deployment qualification.

## Audit-capacity remediation requirements

The throttle correction does not bound journal growth: rejected API requests
still enter the audit middleware before authentication/throttling. S2 must not
be marked fixed by the new limits. The next audit change needs these explicit
contracts and tests:

1. Bound the audit work and storage that untrusted requests can consume while
   keeping rejected-attempt accounting visible. Privileged mutation intent must
   remain durably committed before the mutation.
2. Signal approaching capacity early, using the existing audit byte/limit
   metrics and an operator-visible alert. Specify how authentication and
   recovery admission use reserved headroom without becoming an unaudited
   privileged mutation path.
3. Preserve canonical records, source identity, destination binding, receiver
   deduplication and exact export accounting through any archive/rollover. The
   current exporter replays the entire journal after restart and has only an
   exporter-lifetime acknowledgement count; that is not a durable deletion
   watermark. Do not delete records based on that count.
4. Specify bounded behavior when the receiver is unavailable or disk is full.
   No silent loss of unexported privileged records, no unbounded archive growth,
   and no successful response for an uncertain durable change.
5. Cover crash points, directory publication uncertainty, backup/restore and
   upgrade/downgrade compatibility before enabling online rollover. Until then,
   the existing stopped-service archive/replay procedure is the supported
   maintenance path.

Restricted before/after evidence is under
artifacts/m4-admin-availability-20261120. No service is restarted, no live account
or MFA factor is changed, and no new VM disk is created by these tests. Next
implement the bounded audit-admission/capacity design and its failure tests,
then return to publication durability, history and candidate qualification.

The subsequent audit-admission source batch mitigates untrusted journal filling
with bounded denial/authentication records, reserved outcomes, recovery headroom
and a capacity health warning. The historical exhaustion reproduction above
remains valid for its pinned baseline. The finite trusted-capacity/archive gate
is still open. [New admission semantics and evidence](M4-AUDIT-ADMISSION.md).
