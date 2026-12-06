#!/usr/bin/env bash
set -euo pipefail
umask 077

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
version=${1:?usage: package-compose-preview.sh PREVIEW_VERSION OUTPUT_DIRECTORY}
output=${2:?provide an output directory}
if [[ ! $version =~ ^[0-9]+\.[0-9]+\.[0-9]+-preview\.[0-9]+$ ]]; then
    echo "Use a preview version such as 2.0.0-preview.1." >&2
    exit 2
fi

image=jiro:$version
platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")
[[ $platform == linux/amd64 ]]
image_id=$(docker image inspect --format '{{.Id}}' "$image")
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)
bundle="jiro-$version-linux-amd64"
mkdir -- "$output/$bundle"
cd -- "$output/$bundle"

sed 's/^    build: \.$/    pull_policy: never/' "$root/compose.yaml" >compose.yaml
mkdir -p deploy/compose scripts config docs
cp -R -- "$root/deploy/compose/sample" deploy/compose/
pilot_tools=(scripts/compose_host_preflight.py scripts/deployment_preflight.py scripts/pilot.py)
pilot_templates=(config/deployment.example.json config/deployment-review.example.json config/pilot.business.example.json)
for file in "${pilot_tools[@]}" "${pilot_templates[@]}"; do
    cp -- "$root/$file" "$file"
done
for file in "${pilot_tools[@]}"; do
    python3 -B -E -s "$file" --help >/dev/null
done
# Docker bind-mounts this directory for the unprivileged sample server.
chmod 0755 deploy/compose/sample
chmod 0644 deploy/compose/sample/*.html
cp -- "$root/LICENSE" "$root/NOTICE" .
cp -- "$root/docs/LOCAL-FEEDBACK.md" docs/
docker image save "$image" | gzip -n >jiro-image.tar.gz
printf 'JIRO_IMAGE=%s\n' "$image" >.env
# Lock the selected image before assembling the package metadata.
[[ $(docker image inspect --format '{{.Id}}' "$image") == "$image_id" ]]
printf '%s\n' "$image_id" >image-id.txt

cat >README.md <<'EOF'
# Jiro Linux Compose preview

On a Linux amd64 host with Docker Engine and Compose v2, verify the files,
load the image and start the sample service. Run the commands from this directory.

```sh
sha256sum -c SHA256SUMS
docker load -i jiro-image.tar.gz
docker compose -p jiro-preview up --wait
```

The sample backend uses a pinned public Docker image. Docker fetches it when
it is absent from the host. The Jiro image is included in this bundle.

Open http://127.0.0.1:18080/ on the Linux host. Try the blocked sample page
and then open http://127.0.0.1:18081/ to inspect the security event. The console
and site use the host's loopback listeners. Use SSH forwards from another computer.

Retrieve the console credential from a private terminal:

```sh
docker compose -p jiro-preview exec -T jiro cat /var/lib/jiro/admin-token
```

Use the same project name for stop, resume, backup and upgrade operations.
`docker compose -p jiro-preview down` removes the containers and preserves state.

## Prepare a pilot host

The bundled preflight uses Python 3 and the host's local Docker socket.
Run it against your staging Compose deployment after starting both the
gateway and the event collector. Use the actual project name and the
image ID in `image-id.txt`. The demo above has no event collector.

```sh
python3 scripts/compose_host_preflight.py --help
python3 scripts/deployment_preflight.py --help
```

The `config` directory contains example manifests. Keep the completed files
and credentials in a private operator directory. The Compose host preflight
reads deployment state and reports JSON. It does not start a pilot.
For administrator-approved local feedback collection, see
[Local feedback reports](docs/LOCAL-FEEDBACK.md).
EOF

sha256sum .env compose.yaml image-id.txt jiro-image.tar.gz README.md LICENSE NOTICE \
    docs/LOCAL-FEEDBACK.md deploy/compose/sample/*.html "${pilot_tools[@]}" "${pilot_templates[@]}" >SHA256SUMS
printf '%s\n' "$output/$bundle"
