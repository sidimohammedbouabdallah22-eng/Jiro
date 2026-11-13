# Extended browser and shared-source endurance

The 13 November 2026 run is in progress, not a passing qualification. Its exact
package remains the selected M4 candidate; no WAF runtime or rules changed.
The initial one-minute baseline passes browser, responsiveness and resource
requirements. The remaining scheduled workload is 15 minutes each of ERP,
storefront and simultaneous abuse, then 30 minutes with legitimate users and
abuse sharing one source address: 76 minutes including baseline, plus setup,
drain, integrity verification and cleanup. Retain any failed phase.

`qualify-browser-nat.py --extended-endurance` explicitly opts into longer
bounded phases. Default screens retain the five-minute ceiling. Extended
external phases are limited to 30 minutes each and shared-source phases to
60 minutes, in whole minutes. The report pins the schedule. The independent
checker reconstructs phase durations and requires matching browser deadlines;
removing a schedule cannot promote a longer phase through legacy validation.

The browser subprocess deadline is the greater of 15 minutes and the phase
length plus two minutes. This permits the longer workload to finish; it does
not relax the existing five-second coverage tolerance, latency budgets, exact
upload round trips or rejection/error checks. Resource budgets still apply to
every minute-long window and the whole phase. Event delivery and all prior/new
file contents still require independent reconciliation from captured bytes.

Preparation found that the old 4,000-second sampler and one-hour WSL keepalive
would end before this schedule. Both now have four-hour ceilings. Normal
cleanup stops them earlier. These are qualification-tool limits; gateway and
application resource allocations are unchanged. The lab retains a four-CPU,
four-GiB service slice and is not an independent continuously available host.

All 116 focused tooling tests pass. The previous five-minute-per-phase capture
also passes the updated checker in memory without rewriting historical proof.
No extended pass, platform-stability qualification or business-pilot entry is
claimed yet. Measurement sources are frozen for this run.

Reproduction on the explicitly owned isolated WSL fixture:

```sh
python scripts/qualify-browser-nat.py --package QUALIFIED_PACKAGE --wsl-fixture OWNED_FIXTURE --abuse-seconds 900 --shared-abuse-seconds 1800 --extended-endurance --nat-client-buffer-mib 24 --nat-body-rate-kib 192 --nat-body-burst-kib 5120 --reserve-upload-body --prior-files PRIOR_FILE_MANIFEST
python scripts/check-browser-nat-evidence.py PRIVATE_RESULT --package QUALIFIED_PACKAGE
```

Next: inspect the full result and independent evidence, fix any failures, then
continue selected-deployment capacity, recovery, real-recipient and off-host
qualification. Independent review and the reviewed 30-day pilot remain required.
Personal manual testing stays deferred.
