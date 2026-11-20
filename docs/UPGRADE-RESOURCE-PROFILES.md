# Resource-aware upgrade and rollback rehearsal

Resource limits are process settings, separate from the rollbackable policy.
The default rehearsal uses 64 active requests, 256 connections, 256 MiB of
body-buffer budget, a 15-second body deadline and a 60-second request deadline.
A deployment using different settings must pass those settings to rehearsal:

```sh
waf-admin upgrade-check -backup /private/checkpoint -candidate /trusted/waf-server \
  -max-concurrent 64 -max-connections 128 -buffer-mib 64 \
  -body-timeout 15s -request-timeout 30s
```

The same five flags apply to `rollback`. Omitted settings retain the documented
defaults; specifying any resource flag requests an explicit profile. The candidate
must advertise `resource_limits_probe: 1` and echo the exact requested profile.
Older candidates cannot qualify an explicit profile through this protocol and are
refused; default-profile compatibility checks remain available. A successful
rehearsal proves compatibility with the supplied profile, not that a service unit
actually uses it. Operators must compare the running service settings separately.

The offline probe validates explicit bounds before shifting MiB to bytes. It
compiles policy with the requested limits on disposable state copies and preserves
policy, accounts, audit records, event accounting and collector receipts. It opens
no listener. It does not change the service, automatically raise limits, or restore
old authorization state into a running deployment.

The regression fixture uses eight applications with 10 MiB request limits. The
256 MiB default cannot fit their worst-case per-application reservation; 321 MiB
can. Both in-process and executable rehearsals test this distinction, verify the
unchanged checkpoint and prepare rollback into a new destination.
