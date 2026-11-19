# Windows reference recovery qualification

The 19 November startup repair supplement is uploaded to the private recovery
folder. All three files were downloaded again and matched by size and SHA-256.
The existing restore entry point verified the downloaded encrypted archive and
manifest against the retained recovery key without writing plaintext. Delivery
receipts and browser proof remain in restricted local artifacts.

A real Windows restart left the owned reference VM in `aborted` state. The
logon worker previously skipped that state. The worker now cold-starts aborted
guests and clears the stale resume marker only after a successful start. The
patched scheduled action recovered the services, both business canaries,
identity discovery and external heartbeat. Nineteen monitor tests pass.

The virtual-uplink drill failed its four-minute healthy-heartbeat recovery
deadline despite successful cable restoration commands. Heartbeats were withheld
while the guest was unreachable. Reinitializing the owned NAT adapter restored
guest observations, with the alert check still unhealthy. A subsequent graceful
ACPI shutdown and cold start was used to restore the deployment. This does not
qualify seamless uplink recovery. The VirtualBox NAT log contains a wakeup socket
error and a long guest heartbeat gap. Their causal relationship is unresolved.
Preserve this failed run before attempting another drill.

`scripts/qualify-reference-network.py` bounds the owned adapter fault and uses an
independent native process to restore it. It never changes the physical PC's
network. A successful cable command alone cannot satisfy its recovery gate.
Three tests cover restoration and identity guards.

`scripts/verify-reference-host-recovery.py` arms a healthy baseline and verifies
a later physical Windows boot followed by interactive logon. It requires a
different guest boot, fresh samples and watchdog polls, successful external
heartbeat, unchanged executable/policy, integrity checks and empty monitoring
outboxes. Two tests reject stale and incomplete recovery evidence. Same-boot
execution records that no Windows restart was observed.

The maintainer restarted Windows at 19:13:42 local time on 19 November. The
normal logon task cold-started the powered-off VM. The temporary verifier passed
automatically at 19:19:22, approximately 340 seconds after Windows boot. A new
guest boot, post-boot samples and watchdog polls, external heartbeat, unchanged
server and policy hashes, three database integrity checks and empty outboxes
passed. Eleven evidence cross-checks against the armed baseline pass. Later
status remains healthy. The temporary verifier task was exported and removed
after success. The permanent monitor remains running. Restricted records are
under `artifacts/m4-host-recovery-20261119/pc-restart-2`.

Physical Windows restart with interactive logon passes on this reference.
Two instrumented virtual-uplink repeats pass without a reboot. The original
intermittent failure remains unexplained. Physical Ethernet recovery passes
automated checks, with external message receipt awaiting confirmation in the
[network follow-up](M4-NETWORK-RECOVERY.md). The reference
starts at interactive sign-in. Unattended startup before sign-in is not qualified.
The formal 30-day business pilot has not started.
