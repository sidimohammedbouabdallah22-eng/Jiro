# Review Docker Compose routes

Jiro can propose new application routes from opted-in Compose labels.
An operator runs a one-shot scan on the Linux Docker host and brings the
result to a named Jiro administrator. The gateway and its console use
the resulting JSON file and need no Docker daemon access.

## Enable discovery

This first version supports **a Linux host or host-networked gateway**
sharing the Docker host's loopback interface. All discovered upstreams
use IPv4 loopback HTTP at a fixed, published TCP port. Existing
applications must already have explicit hostnames in Jiro.

Choose one Compose project and set `OPENWAF_DOCKER_DISCOVERY_PROJECT`
to that exact name on the gateway. Set the variable in the Jiro service's
Compose environment or in `/etc/openwaf/openwaf.env` for the packaged
systemd service. A direct launch can use `-docker-discovery-project`.
Restart Jiro during a maintenance window. Keep fixed TCP ports for
the protected listener and management listener.

Add labels to a service you want to expose. The following Compose
fragment shows a sample service that listens on container port 80.
Use a suitable image for your application and choose an unused host
port. Set the project name consistently when starting and scanning.

```yaml
name: storefront
services:
  catalog:
    image: your-catalog-image
    ports:
      - "127.0.0.1:18090:80"
    labels:
      io.jiro.discovery: "true"
      io.jiro.application: "catalog"
      io.jiro.hostname: "catalog.example.test"
      io.jiro.port: "80"
```

- **Discovery** opts that service into proposals.
- **Application** is the unique ID Jiro will use in policy and events.
- **Hostname** is the exact DNS name clients will use to reach Jiro.
- **Port** is the internal TCP port to inspect. The scanner gets the
  corresponding host port from Docker's actual port bindings.

Use one running container per selected service, with one explicit
`127.0.0.1` binding for the labeled port. The scanner rejects wildcard,
IPv6 and ambiguous bindings. Jiro rejects duplicate application IDs,
hostnames, and additions that exceed its application limit. It also
rejects its own listener ports as discovery targets.

## Capture and review the routes

From the same Linux host where the applications run, use an account
that is already allowed to inspect Docker. Run the packaged command.
For rootless Docker, point `-socket` at its local Unix socket.

```sh
waf-admin docker-discover -project storefront > storefront-discovery.json
```

The output contains the project, selected service names, container IDs,
hostnames and port mappings. It excludes environment variables and
mount information. Capture it shortly before review. The snapshot
remains usable for 30 minutes from capture and is tied to the active
policy revision when imported.

1. Sign in as a named deployment administrator. In the console open
   **Review draft → Import Docker routes**, choose the file, and select
   **Preview Docker routes**.
2. Compare the container IDs and port bindings with the intended
   services on the gateway's host. Confirm the hostname, upstream
   response and certificate coverage. Capture a new snapshot if a
   container was recreated or a binding changed.
3. Review the policy diff and select **Download Docker draft**. Export
   the active configuration from **System**. Use offline replay with
   the current policy and downloaded candidate, including fixtures for
   the new host and existing applications. Attach the resulting report
   to the same reviewed draft. The console verifies the fingerprints.
4. **Approve and stage** and then **Activate staged policy**. Before
   changing DNS, use `waf-admin check-route` to verify the new route
   through Jiro. Newly added applications start in detection mode.

Activation checks the approved candidate and the audit record for the
exact captured snapshot. Recapture and review if it expires or the
active revision changes. Review captures only from Docker hosts you
administer. The file is operator-supplied evidence, and Jiro does not
contact the Docker daemon to revalidate it.

Discovery adds routes only. To change or retire an active route, use
Jiro's normal application workflow. **Policy history** can restore the
previous complete policy revision. Keep a published port assigned to
its reviewed service until the associated route has been retired or
updated.

[Docker labels](https://docs.docker.com/engine/manage-resources/labels/) ·
[Docker inspect](https://docs.docker.com/reference/cli/docker/container/inspect/) ·
[Policy replay and approval](POLICY-REPLAY.md) ·
[Application configuration](APPLICATIONS.md)
