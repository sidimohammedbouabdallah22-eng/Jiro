# Deployed service observations

## Verified local run

The 12 November 2026 reference `m4-deployment-recovery-1fbf8494` passes native
execution and independent capture verification. All nine observations pass in
both source/restored phases. Both effective unit profiles have MemoryMax 2 GiB,
TasksMax 256 and soft/hard LimitNOFILE 8192. Four browser phases pass, with four
exact security events and 107 administration records. Eighteen invalid claims
are rejected, including wrong binary, unlimited memory, changed process and
missing observations. Shutdown is graceful with no detected serial panic.
All 115 focused tooling tests pass; the prior capture remains valid without
rewriting its evidence. Private captures and source hashes are retained locally.
This does not resolve retained platform failures or qualify workload headroom.

The Linux reference recovery drill observes the live `openwaf.service` process
before checkpoint and after restoration. `scripts/deployment_host.py` is a
read-only helper called by the drill; it does not start a business pilot or
change the service. It is not a remote attestation endpoint.

The observation checks the running executable inode and installed executable
against the selected package's server SHA-256, the resolved process policy
argument against the expected file, and policy bytes for changes during the
observation. It checks process start ticks and service PID again to reject
replacement during collection. The independent verifier reconciles policy
hashes with checkpoint/restored files and reevaluates captured facts instead of
accepting a cached success flag.

Only selected systemd properties are collected: active state, service identity,
finite memory/task/file limits and sandbox settings. Process observations
include non-root UIDs, no-new-privileges and empty effective/bounding capabilities.
Systemd resource settings are configuration evidence, not measurements of spare
capacity, hard CPU isolation, or a substitute for workload endurance. Reports
omit raw command lines, environment variables, credentials, file paths,
certificates and log payloads. Full recovery captures remain restricted because
they contain sensitive lab state.

Host and boot identities are domain-separated hashes of machine-id and boot-id.
Cloned machine IDs can collide; hashes do not establish physical ownership or
separate failure domains. Source and restored observations must identify the
same host/boot, preserving the actual same-VM scope of this reference drill.

A local privileged operator can alter the observer and its evidence. Frozen
sources support reproducibility and accidental-drift checks; they do not provide
hardware-backed trust or continual measurement. A later binary replacement
preserving policy revision remains outside the pilot's remote health probes.
Control deployment changes and rerun qualification when artifacts, deployment
subjects or configuration change.

Every observation remains `scope: lab`, with platform stability, capacity and
actual deployment qualification explicitly false. Functional success cannot
pass business preflight. Retained guest kernel and boot failures remain open.
[Platform limits](M4-PLATFORM-DIAGNOSTICS.md),
[entry requirements](DEPLOYMENT-PREFLIGHT.md).

Run the existing owned reference procedure only on its isolated disposable VM:

```sh
python scripts/qualify-deployment-recovery.py --vm OWNED_VM --disposable-vm --package QUALIFIED_PACKAGE --browser --browser-runtime VERIFIED_RUNTIME
python scripts/check-deployment-recovery-evidence.py PRIVATE_RESULT --package QUALIFIED_PACKAGE
python -m unittest discover -s scripts -p test_identity_recovery.py
```

Next: selected-host stability/capacity and deployment trust/recovery evidence,
real recipient delivery and independent supervision, followed by external review
and the reviewed 30-day pilot. Personal manual testing remains deferred.
