#!/usr/bin/env bash
set -euo pipefail

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
previous_root=$(cd -- "${1:?provide the previous checkout or both unpacked preview directories}" && pwd)
project="jiro-upgrade-smoke-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
common=(docker compose --project-name "$project")
case $# in
    1)
        previous=("${common[@]}" --project-directory "$previous_root" -f "$previous_root/compose.yaml")
        candidate=(env JIRO_IMAGE=jiro:2.0-preview-health "${common[@]}" --project-directory "$root" -f "$root/compose.yaml")
        startup=(--build)
        ;;
    2)
        candidate_root=$(cd -- "$2" && pwd)
        for bundle in "$previous_root" "$candidate_root"; do
            (
                cd -- "$bundle"
                sha256sum -c SHA256SUMS
                docker load -i jiro-image.tar.gz
                image=$(sed -n 's/^JIRO_IMAGE=//p' .env)
                test "$(docker image inspect --format '{{.Id}}' "$image")" = "$(cat image-id.txt)"
            )
        done
        previous=(env -u JIRO_IMAGE "${common[@]}" --env-file "$previous_root/.env" --project-directory "$previous_root" -f "$previous_root/compose.yaml")
        candidate=(env -u JIRO_IMAGE "${common[@]}" --env-file "$candidate_root/.env" --project-directory "$candidate_root" -f "$candidate_root/compose.yaml")
        startup=(--no-build --pull never)
        ;;
    *)
        echo 'Pass a previous checkout or both unpacked preview directories.' >&2
        exit 2
        ;;
esac

cleanup() {
    status=$?
    if (( status != 0 )); then
        "${candidate[@]}" logs --no-color >&2 || true
    fi
    "${candidate[@]}" down --volumes >/dev/null || status=1
    exit "$status"
}
trap cleanup EXIT

admin() {
    "${previous[@]}" exec -T jiro cat /var/lib/jiro/admin-token |
        awk '{printf "header = \"Authorization: Bearer %s\"\n", $0}' |
        curl --disable --noproxy '*' --fail --silent --show-error --max-time 8 --config - \
            "http://127.0.0.1:18081/api/v1/$1"
}
business() {
    curl --disable --noproxy '*' -fsS --max-time 8 http://127.0.0.1:18080/ |
        grep -Fq 'This response came from the sample backend.'
}
generate_block() {
    test "$(curl --disable --noproxy '*' -sS --max-time 8 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/blocked.html)" = 403
}

"${previous[@]}" up "${startup[@]}" --wait --wait-timeout 90
business
generate_block
baseline_policy=$(admin config)
baseline_event=$(admin 'events/search?action=blocked')
baseline_token=$("${previous[@]}" exec -T jiro sha256sum /var/lib/jiro/admin-token)
baseline_binary=$("${previous[@]}" exec -T jiro sha256sum /usr/local/bin/waf-server)

if [[ $# == 1 ]]; then
    "${candidate[@]}" build jiro
fi
"${previous[@]}" stop jiro
prev_admin=( "${previous[@]}" run --no-deps --rm --pull never -T --entrypoint waf-admin jiro )
new_admin=( "${candidate[@]}" run --no-deps --rm --pull never -T --entrypoint waf-admin jiro )
"${prev_admin[@]}" backup -config /var/lib/jiro/policy.json -binary /usr/local/bin/waf-server -out /var/lib/jiro/upgrade-checkpoint >/dev/null
"${prev_admin[@]}" verify -backup /var/lib/jiro/upgrade-checkpoint >/dev/null
for phase in previous candidate; do
    if [[ $phase == previous ]]; then
        maintenance=( "${prev_admin[@]}" )
    else
        maintenance=( "${new_admin[@]}" )
    fi
    "${maintenance[@]}" upgrade-check -backup /var/lib/jiro/upgrade-checkpoint -candidate /usr/local/bin/waf-server |
        python3 -c 'import json,sys; r=json.load(sys.stdin)["result"]; assert r["compatible"] and not r["changes"]'
done

"${candidate[@]}" up --no-build --pull never --wait --wait-timeout 90
new_binary=$("${candidate[@]}" exec -T jiro sha256sum /usr/local/bin/waf-server)
test "$new_binary" != "$baseline_binary"
"${candidate[@]}" exec -T jiro waf-server -check-health -admin=127.0.0.1:18081 -admin-token-file=/var/lib/jiro/admin-token
test "$(admin config)" = "$baseline_policy"
test "$(admin 'events/search?action=blocked')" = "$baseline_event"
test "$baseline_token" = "$("${candidate[@]}" exec -T jiro sha256sum /var/lib/jiro/admin-token)"
business
generate_block
updated_events=$(admin 'events/search?action=blocked')
python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"])==2' <<<"$updated_events"

"${candidate[@]}" stop jiro
"${prev_admin[@]}" backup -config /var/lib/jiro/policy.json -binary /usr/local/bin/waf-server -out /var/lib/jiro/pre-rollback >/dev/null
"${prev_admin[@]}" upgrade-check -backup /var/lib/jiro/pre-rollback -candidate /usr/local/bin/waf-server |
    python3 -c 'import json,sys; r=json.load(sys.stdin)["result"]; assert r["compatible"] and not r["changes"]'
"${previous[@]}" up --no-build --pull never --wait --wait-timeout 90
test "$baseline_binary" = "$("${previous[@]}" exec -T jiro sha256sum /usr/local/bin/waf-server)"
test "$baseline_token" = "$("${previous[@]}" exec -T jiro sha256sum /var/lib/jiro/admin-token)"
test "$(admin config)" = "$baseline_policy"
test "$(admin 'events/search?action=blocked')" = "$updated_events"
business
echo "PASS: two distinct gateway builds, offline upgrade checks, live cutover and state-preserving rollback"
