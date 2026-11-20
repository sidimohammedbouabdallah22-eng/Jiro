# Recovered-reference operating profile

The 19 November review prepares eight evidence-backed operator records in
artifacts/operator-review-20261119. Their subject is the observed local
one-vCPU/four-GiB deployment, its exact package/executable/policy, named HTTPS
origins and hashed Telegram/Healthchecks destinations. The records are lab
drafts with explicit missing observations and blocking findings. They contain
no credentials and assert no maintainer or independent-review approval.

The offline deployment preflight rejects the draft bundle. The live schema-1
lab collector and its mode remain unchanged. No business window is started.
Fresh trusted-name, wrong-name and untrusted-chain checks pass for the console
and both application origins.

## Temporary capacity screen

The observed one-vCPU reference has no explicit gateway CPU quota or
GOMAXPROCS. Historical four-vCPU results do not automatically qualify that
configuration. A separate temporary profile uses four vCPUs/four GiB, a 250%
gateway CPU quota and GOMAXPROCS=3, with native cgroup/environment readback.
Its resource controls are runtime-only. A clean shutdown and cold start return
the reference to one vCPU and remove the temporary controls.

scripts/m4_reference_profile_guest.py exercises the recovered deployment
without creating new application containers, volumes or VM disks. The intended
sequence is a 60-second baseline, 120 seconds with a separate source address,
and 120 seconds with legitimate and adverse traffic sharing an actual source
address. Two hostile workers send bounded large JSON bodies and periodic XSS
probes. Six worker slots remain available for the offered legitimate workload,
with an explicitly bounded queue. No forwarded-header identity is trusted.

Legitimate work performs both database canaries and real 700-KiB mixed-language
CSV uploads to an existing invoice. Downloaded bytes must match the fixture.
Only registered filenames with the run's unique prefix are deleted afterward
through the application's native API; a download check verifies absence.
Business records, policy limits, thresholds and exceptions are not tuned to
make the screen pass.

Navigation p95 must remain within two seconds and upload/download workflow p95
within ten seconds, including generator queue delay. The p95 calculation uses
nearest rank so a small sample cannot hide its slowest request. CPU and memory
samples retain the observed host share and available-memory headroom.

Startup receives a separate 600-second warmup budget, since the earlier
recovered deployment took about 340 seconds. This does not relax either
request-latency budget.

The host harness preserves a pre-run checkpoint, uses a separate native
restoration process, and returns the allocation to its original profile.
Event stores use exclusive SQLite connections, so their verification is a
planned offline comparison after delivery drains. It checks database integrity,
identical sender/receiver record contents, and security-event occurrences against
the observed WAF refusals. Upstream HTTP 403 responses are not WAF blocks.

## Retained harness corrections

The initial attempt encountered byte-valued SQLite payloads where the harness
expected text. The next attempt passed its baseline and checksum uploads but
stopped at an overly restrictive generator backlog guard. Its event comparison
also treated an upstream 403 as a WAF security event. Those failed attempts remain
in artifacts/m4-reference-profile-20261119.

The corrected screen distinguishes WAF refusal bodies/admission responses,
retains queue delay in responsiveness measurements, handles SQLite bytes/text,
and waits for restored SSH before starting services. These are qualification
harness corrections, not evidence of a fixed WAF detection or event-loss defect.
The original executable and policy stay pinned.

This short screen cannot satisfy the representative endurance/capacity gate.
Longer workload coverage, chosen deployment limits, operator acceptance, host
availability and independent review remain open. See the
[pilot-entry review](M4-PILOT-ENTRY-REVIEW.md).

## Completed screen and 20 November verification

The full corrected run uses 798 captured requests and ten checksum-verified
uploads. All test attachments are deleted. The policy is unchanged, and the
normal one-vCPU reference is restored and healthy. No new VM disk or application
image was created for this screen.

| Phase | Navigation p95, scheduled seconds | Upload/download p95 seconds |
| --- | --- | --- |
| Baseline | 0.413 | 3.249 |
| Separate source abuse | 3.726 | 8.006 |
| Shared source abuse | 4.184 | 8.837 |

The screen fails the two-second navigation target. Measured queue delay is a
material part of the tail: separate-source queue p95 is about 1.8 seconds;
shared-source queue p95 reaches about 2.6 seconds. This does not establish that
all delay is caused by the gateway. In the shared phase, storefront network
request p95 is also about three seconds, so removing generator queue delay alone
cannot establish a pass.

All 130 security-event occurrences reconcile exactly with the receiver. Both
SQLite stores pass integrity checks and have identical records. Nevertheless,
there is one uncertain ingestion acknowledgement, one persistence-error counter
increment and three export failures before successful drain. Zero final loss
cannot substitute for the acknowledgement/reliability gate.

The retained resource recorder has 206 samples over 300.9 seconds. Its maximum
sample gap is 4.89 seconds, but total coverage misses the 80% minimum. Collected
samples show a maximum 60-sample CPU mean of 9.6% and at least 2,344 MiB available
memory. Headroom remains unqualified because coverage is insufficient.

The executing helper source is preserved byte-for-byte with the capture. Public
reporting guards were tightened after that run to reject missing coverage and
application-level attack refusals; the retained capture is checked against those
conditions independently. Failed native helper runs now return a nonzero status.

scripts/check_reference_profile.py checks the retained capture, including final
acknowledgement counters, sampling, source identity, cleanup and restoration.
It correctly returns failure for this run. Nine helper/checker regression tests
cover false-pass cases. Fifteen existing pilot-preflight tests also pass.

Prepared operator records include this failed screen and remain lab drafts.
The earlier 76-minute four-CPU success used the isolated WSL2 lab. It cannot
qualify this VirtualBox deployment by allocation size alone. The next work is to
separate generator/sampler scheduling from server latency and isolate the event
acknowledgement delay before extending endurance.

The 20 November scheduling diagnostic separates the recorder from the generator.
Its untraced multicore control fails during guest-kernel warmup, so the selected
VirtualBox/NEM path is excluded from further capacity claims until requalified.
The single-CPU reference is recovered, with stale-boot health reporting fixed.
[Evidence and next stable-platform replay](M4-SCHEDULING-ACK-DIAGNOSTICS.md).
