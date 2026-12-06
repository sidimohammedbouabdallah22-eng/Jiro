# Try Jiro with Docker Compose

This preview runs Jiro and a sample website on a Linux amd64 host. Use Docker
Engine with the Compose v2 plugin, plus curl for the checks below. Building
from a checkout also requires Docker Buildx. The three demo listeners are
loopback only, and the gateway runs under UID 10001.

Before choosing a CPU or memory budget for a pilot, review the tested
mix of application traffic, proxy load and upstream resource use.
[Business workload and sizing evidence](JIRO-2.0-HTTPS-ENDURANCE.md)

## Verify and install a packaged preview

For a preview built by the **Package Compose preview** GitHub Actions
workflow, download and extract the workflow artifact. Run these commands in
the extracted artifact directory. Set `version` to the version you downloaded
and use an authenticated GitHub CLI for the provenance checks.

```sh
version=2.0.0-preview.4
bundle="jiro-$version-linux-amd64"
sha256sum -c SHA256SUMS
gh attestation verify "$bundle.tar.gz" \
  --repo sidimohammedbouabdallah22-eng/Jiro \
  --signer-workflow sidimohammedbouabdallah22-eng/Jiro/.github/workflows/compose-preview-release.yml \
  --source-ref refs/heads/main
gh attestation verify "$bundle.spdx.json" \
  --repo sidimohammedbouabdallah22-eng/Jiro \
  --signer-workflow sidimohammedbouabdallah22-eng/Jiro/.github/workflows/compose-preview-release.yml \
  --source-ref refs/heads/main
tar -xzf "$bundle.tar.gz"
cd "$bundle"
sha256sum -c SHA256SUMS
docker load -i jiro-image.tar.gz
docker compose -p jiro-preview up --wait
```

The SPDX file inventories the gateway image. The sample backend uses a
separate image, pinned in the Compose file. Local development bundles use
checksums and are identified separately from workflow-attested builds.
Select an image built with Go 1.27.4 or later. Earlier preview images
built with Go 1.27.3 contain the affected standard library.
[Go advisory GO-2026-6859](https://pkg.go.dev/vuln/GO-2026-6859)
Run the remaining Compose examples with `-p jiro-preview` throughout
when using the packaged preview.

For an approved trial, see [local feedback reports](LOCAL-FEEDBACK.md)
for opt-in collection and administrator preview/download.

## Start the demo

If building the demo from a Jiro checkout on the Linux host:

```sh
docker compose up --build --wait
docker compose ps
```

The management listener uses Linux host networking so Jiro can enforce its
loopback binding. The protected site is on port 18080, the console is on
18081, and the sample backend is on 18082. These ports must be free.

Open the protected sample site at `http://127.0.0.1:18080/`. The **Try the
blocked sample page** link should return 403 from the demo's explicit path
rule. This gives you a predictable event to investigate.

```sh
curl --fail http://127.0.0.1:18080/
curl -i http://127.0.0.1:18080/blocked.html
```

Open `http://127.0.0.1:18081/` and choose **Bootstrap / recovery token**.
Retrieve the generated credential in a private terminal on the host and
paste it directly into the console. Keep it out of tickets and screenshots.

```sh
docker compose exec -T jiro cat /var/lib/jiro/admin-token
```

In **Security events**, select **Blocked**, open the sample event, and check
the application, policy revision, path and rule ID. On a remote Linux host,
forward both loopback ports over SSH before opening the browser:

```sh
ssh -N -L 18080:127.0.0.1:18080 -L 18081:127.0.0.1:18081 operator@linux-host
```

## Stop, resume and inspect

```sh
docker compose logs --tail=60 jiro
docker compose stop
docker compose up --no-build --wait
```

Compose retains the `jiro-state` volume across routine stops and container
re-creation. It holds the policy, event history, audit journal, accounts and
bootstrap credential. Use `docker compose down` to remove the demo containers
while retaining state. The `--volumes` option deletes the demo state.

If a service stays unhealthy, check the logs and availability of the three
loopback ports. Keep the working directory and Compose project name consistent
so Compose selects the same state volume.

The Compose health check reads the authenticated gateway health endpoint. Run
it directly for a quick check of the gateway and durable storage:

```sh
docker compose exec -T jiro waf-server -check-health \
  -admin=127.0.0.1:18081 -admin-token-file=/var/lib/jiro/admin-token
```

Verify an actual request to the protected site as well. That check covers
the upstream path. On a build with `waf-admin check-route`, verify the demo
using its expected page text:

```sh
docker compose exec -T jiro waf-admin check-route \
  -url http://127.0.0.1:18080/ \
  -body-contains 'This response came from the sample backend.'
```

For an application with its own hostname and certificates, see
[live route verification](APPLICATIONS.md#verify-the-route-before-changing-dns).

## Verify a backup

Use a new directory name each time. Stop Jiro before taking a checkpoint so
the local event store and audit journal are closed. These demo commands assume
the default local event store and no dedicated collector.

```sh
docker compose stop jiro
docker compose run --no-deps --rm -T --entrypoint waf-admin jiro \
  backup -config /var/lib/jiro/policy.json -binary /usr/local/bin/waf-server \
  -out /var/lib/jiro/checkpoint-01
docker compose run --no-deps --rm -T --entrypoint waf-admin jiro \
  verify -backup /var/lib/jiro/checkpoint-01
docker compose cp jiro:/var/lib/jiro/checkpoint-01 ./checkpoint-01
docker compose up --no-build --wait
```

Move the verified copy to protected backup storage. The checkpoint can include
account state, logs and a binary. Protect the bootstrap token separately.
Use the [backup and recovery guide](BACKUP-RESTORE-UPGRADES.md) to prepare a
restore into a new destination and rehearse upgrade or rollback with the
exact image and state. Restore and activation are separate operations.

## Upgrade or roll back to a different image

Keep both versioned Compose bundles and their images. Use the same Compose
project name throughout. Check `docker compose ls` for the existing name
before switching bundles. A different project name selects a different volume.

With the current bundle stopped and its checkpoint verified, run the candidate's
offline compatibility check against that checkpoint. Replace the example
bundle path, image, and project name with the actual values:

```sh
JIRO_IMAGE=jiro:2.0.0-preview.4 docker compose -p jiro-demo -f /path/to/candidate/compose.yaml \
  run --no-deps --rm --pull never -T --entrypoint waf-admin jiro \
  upgrade-check -backup /var/lib/jiro/checkpoint-01 \
  -candidate /usr/local/bin/waf-server
```

When it passes, start the candidate with the same bundle, image and project
name. Use `up --no-build --pull never --wait` to select the exact local image.
Verify the protected response, console sign-in, policy revision and retained
events before making policy or account changes.

For a rollback, stop the candidate, take a new checkpoint and use the prior
image to rehearse compatibility against that current checkpoint. When the
check passes, start the prior bundle and image with the same project name.
This retains recent state. If the prior image cannot read current state,
use the current image's `waf-admin` to prepare a restore from the
pre-upgrade checkpoint into a new destination. Keep the newer checkpoint
for recovery and verify the restored route and console access with the
prior image before cutover. Review any account changes and revocations
before activating restored state.

The bundled profile uses HTTP over loopback and a sample origin. Use the
[Linux operations guide](LINUX-OPERATIONS.md) for deployed TLS, private
management access, origin isolation and supported service setup.
