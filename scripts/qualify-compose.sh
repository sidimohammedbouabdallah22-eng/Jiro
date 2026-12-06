#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
startup=--build
environment=()
if [[ $# == 1 ]]; then
    root=$(cd -- "$1" && pwd)
    unset JIRO_IMAGE
    (
        cd -- "$root"
        sha256sum -c SHA256SUMS
        docker load -i jiro-image.tar.gz
        image=$(sed -n 's/^JIRO_IMAGE=//p' .env)
        test "$(docker image inspect --format '{{.Id}}' "$image")" = "$(cat image-id.txt)"
    )
    startup=--no-build
    environment=(--env-file "$root/.env")
fi
project="jiro-preview-smoke-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
compose=(docker compose "${environment[@]}" --project-directory "$root" --project-name "$project" -f "$root/compose.yaml")

cleanup() {
    status=$?
    if (( status != 0 )); then
        "${compose[@]}" logs --no-color >&2 || true
    fi
    "${compose[@]}" down --volumes >/dev/null || status=1
    exit "$status"
}

trap cleanup EXIT
"${compose[@]}" up "$startup" --wait --wait-timeout 90
test "$("${compose[@]}" exec -T jiro id -u)" = 10001
test "$("${compose[@]}" exec -T jiro stat -c '%a' /var/lib/jiro/admin-token)" = 600
token_fingerprint=$("${compose[@]}" exec -T jiro sha256sum /var/lib/jiro/admin-token)

admin_get() {
    "${compose[@]}" exec -T jiro cat /var/lib/jiro/admin-token |
        awk '{printf "header = \"Authorization: Bearer %s\"\n", $0}' |
        curl --disable --noproxy '*' --fail --silent --show-error --max-time 8 --config - \
            "http://127.0.0.1:18081/api/v1/$1"
}

curl --disable --noproxy '*' -fsS --max-time 8 http://127.0.0.1:18080/ |
    grep -Fq 'This response came from the sample backend.'
"${compose[@]}" exec -T jiro waf-admin check-route -url http://127.0.0.1:18080/ \
    -body-contains 'This response came from the sample backend.' |
    python3 -c 'import json, sys; r=json.load(sys.stdin); assert r["ok"] and r["result"]["status"]==200'
test "$(curl --disable --noproxy '*' -sS --max-time 8 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/blocked.html)" = 403
before=$(admin_get 'events/search?action=blocked')
python3 -c 'import json, sys; e=json.load(sys.stdin)["items"]; assert len(e)==1 and e[0]["path"]=="/blocked.html" and e[0]["matches"][0]["id"]==10001' <<<"$before"

"${compose[@]}" up --no-build --force-recreate --wait --wait-timeout 90
test "$token_fingerprint" = "$("${compose[@]}" exec -T jiro sha256sum /var/lib/jiro/admin-token)"
test "$before" = "$(admin_get 'events/search?action=blocked')"
admin_get health | python3 -c 'import json, sys; assert json.load(sys.stdin)["healthy"]'
if [[ ${JIRO_FEEDBACK:-0} == 1 ]]; then
    admin_get 'feedback?days=7' | python3 -c 'import json, sys; r=json.load(sys.stdin); assert r["schema"]==1 and r["window_days"]==7 and r["requests"]>=2 and r["local_storage_healthy"]'
    echo 'PASS: local feedback report retained across container re-creation'
fi

"${compose[@]}" stop jiro
maintenance=( "${compose[@]}" run --no-deps --rm -T --entrypoint waf-admin jiro )
"${maintenance[@]}" backup -config /var/lib/jiro/policy.json -binary /usr/local/bin/waf-server -out /var/lib/jiro/smoke-checkpoint >/dev/null
"${maintenance[@]}" verify -backup /var/lib/jiro/smoke-checkpoint >/dev/null
"${maintenance[@]}" restore -backup /var/lib/jiro/smoke-checkpoint -out /var/lib/jiro/smoke-restored >/dev/null
"${compose[@]}" run --no-deps --rm -T --entrypoint waf-server jiro \
    -check-config -config /var/lib/jiro/smoke-restored/state/policy.json >/dev/null
"${compose[@]}" up --no-build --wait --wait-timeout 90
test "$before" = "$(admin_get 'events/search?action=blocked')"
echo "PASS: non-root startup, sample routing, durable block, re-creation, backup, restore and restart"
