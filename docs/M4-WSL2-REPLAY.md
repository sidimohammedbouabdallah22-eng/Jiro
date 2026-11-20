# Bounded WSL2 browser and abuse replay

20 November 2026. The existing owned WSL2 lab completes a five-phase browser/API
screen with cached Dolibarr and PrestaShop fixtures. Each phase runs for 60
seconds: baseline, ERP abuse, storefront abuse, combined abuse and combined
abuse sharing the legitimate browsers' TCP source. No new VM disk is created.

The service slice retains four CPUs and four GiB of memory. The gateway uses
250% CPU quota and GOMAXPROCS=3. The candidate retains the established shared-NAT
body limits and the Dolibarr upload-route reservation. The package SHA-256 is
29a27ddcbe2767d672cd47adf18376ac8f19dc7e9416a3e531dee1b786c9e2f9.

## Results

| Phase | Navigation p95 | File workflow p95 | Aggregate CPU |
|---|---:|---:|---:|
| Baseline | 1.673 s | 3.813 s | 24.79% |
| ERP abuse | 1.108 s | 3.895 s | 29.87% |
| Storefront abuse | 1.246 s | 7.187 s | 55.31% |
| Combined abuse | 1.141 s | 4.599 s | 53.75% |
| Shared-source combined abuse | 1.269 s | 7.784 s | 60.79% |

All phases pass browser correctness, integrity, coverage and resource checks.
The native harness retains its five-second navigation, twenty-second wave,
ten-second file and 80% aggregate CPU budgets. A separate assessment applies
the recovered-reference two-second navigation target; all five phases pass it.
This does not replace the native budgets or establish a new deployment SLA.

The retained evidence checker independently verifies:

- 4,267 captured requests, 80 browser sessions and 50 uploads of 700 KiB each;
  all 35,840,000 uploaded bytes are checksum-verified.
- 321 durable records representing 1,051 security-event occurrences, reconciled
  with receiver evidence. No queue drops, write failures, ingest timeouts or
  export failures are recorded. The maximum observed commit is 318.258 ms.
- Business-state checks, restored policy, empty delivery backlog and spool,
  successful owned cleanup, and shutdown of the owned WSL2 lab.

The host retains approximately 27.98 GiB free after capture. The functional
one-vCPU VirtualBox reference remains separate. The clock, allocation and
browser evidence-checker suites pass 27 tests.

## Scope and remaining work

This is a bounded synthetic Chromium/API screen using the cached business
fixtures and source-bound HTTP proxies. It is not an identical replay of the
recovered HTTPS/Keycloak deployment. It does not resolve the original uncertain
acknowledgement, qualify a production host, or start the business pilot.
The independent checker explicitly reports endurance_profile_qualified=false:
the adverse phases are sixty seconds, not the required five minutes or longer.

Restricted evidence is retained under artifacts/m4-business-abuse-82b17103;
the plan, source-bound result assessment and disk inventory are under
artifacts/m4-wsl-replay-20261120. Do not publish private fixtures or databases.

Next run the established five-minute-per-adverse-phase endurance sequence on
this WSL2 path, retaining the separate two-second assessment and exact event
accounting. Then qualify the HTTPS/identity deployment on a stable execution
path; its original failed profile remains open. M4 and pilot entry remain open.

The planned five-minute adverse phases subsequently pass independent
verification. [Endurance measurements and remaining deployment scope](M4-WSL2-ENDURANCE.md)
retain the original HTTPS/identity acknowledgement finding and open M4 gates.
