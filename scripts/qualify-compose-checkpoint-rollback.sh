#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 2 ]]; then
    echo 'Pass the unpacked prior and candidate Compose preview directories.' >&2
    exit 2
fi
prior_root=$(cd -- "$1" && pwd)
candidate_root=$(cd -- "$2" && pwd)
for bundle in "$prior_root" "$candidate_root"; do
    (
        cd -- "$bundle"
        sha256sum -c SHA256SUMS
        docker load -i jiro-image.tar.gz
        image=$(sed -n 's/^JIRO_IMAGE=//p' .env)
        test "$(docker image inspect --format '{{.Id}}' "$image")" = "$(cat image-id.txt)"
    )
done
project="jiro-checkpoint-$(od -An -N6 -tx1 /dev/urandom | tr -d ' \n')"
restored_container="$project-restored"
common=(env -u JIRO_IMAGE docker compose -p "$project")
prior=("${common[@]}" --env-file "$prior_root/.env" -f "$prior_root/compose.yaml")
candidate=("${common[@]}" --env-file "$candidate_root/.env" -f "$candidate_root/compose.yaml")
prior_admin=("${prior[@]}" run --no-deps --rm --pull never -T --entrypoint waf-admin jiro)
new_admin=("${candidate[@]}" run --no-deps --rm --pull never -T --entrypoint waf-admin jiro)
new_shell=("${candidate[@]}" run --no-deps --rm --pull never -T --entrypoint sh jiro)
state=/var/lib/jiro
rollback_dir="$state/recovered-prior"
current_files=(policy.json policy.json.events.db collector.db admin-token)

cleanup() {
    status=$?
    if docker inspect "$restored_container" >/dev/null 2>&1; then
        docker stop --time 10 "$restored_container" >/dev/null || status=1
    fi
    "${candidate[@]}" down --volumes >/dev/null || status=1
    exit "$status"
}
trap cleanup EXIT

read_events() {
    "$@" |
        awk '{printf "header = \"Authorization: Bearer %s\"\n", $0}' |
        curl --disable --noproxy '*' -fsS --max-time 3 --config - \
            'http://127.0.0.1:18081/api/v1/events/search?action=blocked'
}

block() {
    test "$(curl --disable --noproxy '*' -sS --max-time 8 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/blocked.html)" = 403
}

"${prior[@]}" up --no-build --pull never --wait --wait-timeout 90
block
prior_events=$(read_events "${prior[@]}" exec -T jiro cat "$state/admin-token")
"${prior[@]}" stop jiro
"${prior_admin[@]}" backup -config "$state/policy.json" -binary /usr/local/bin/waf-server \
    -admin-token-file "$state/admin-token" -out "$state/pre-feature" >/dev/null
"${new_admin[@]}" verify -backup "$state/pre-feature" >/dev/null

"${candidate[@]}" up --no-build --pull never --wait --wait-timeout 90
block
candidate_events=$(read_events "${candidate[@]}" exec -T jiro cat "$state/admin-token")
python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"]) == 2' <<<"$candidate_events"
"${candidate[@]}" stop jiro

# Generate a pending notice in a real notification-enabled collector.
"${new_shell[@]}" -ec '
    umask 077
    od -An -N32 -tx1 /dev/urandom | tr -d " \n" >collector-ingest
    od -An -N32 -tx1 /dev/urandom | tr -d " \n" >collector-webhook
    event-collector -listen=127.0.0.1:18995 -db=collector.db -db-mib=8 \
        -token-file=collector-ingest -notify-url=http://127.0.0.1:18994/fixture \
        -notify-token-file=collector-webhook -notify-max-pending=2 &
    pid=$!
    gateway_pid=""
    finish() {
        if [ -n "$gateway_pid" ]; then
            kill "$gateway_pid" 2>/dev/null || :
            wait "$gateway_pid" 2>/dev/null || :
        fi
        kill "$pid" 2>/dev/null || :
        wait "$pid" 2>/dev/null || :
    }
    trap finish EXIT
    waf-server -config=policy.json -admin-token-file=admin-token \
        -admin=127.0.0.1:18997 -listen=127.0.0.1:18996 \
        -event-export-url=http://127.0.0.1:18995/v1/events -event-export-token-file=collector-ingest &
    gateway_pid=$!
    for i in $(seq 1 30); do
        if wget -S -O /dev/null http://127.0.0.1:18996/blocked.html 2>&1 | grep -q "403 Forbidden"; then
            break
        fi
        sleep 0.2
    done
    for i in $(seq 1 30); do
        if wget -qO status.json --header "Authorization: Bearer $(cat collector-ingest)" \
            http://127.0.0.1:18995/v1/notifications/status &&
            grep -q "\"pending\":1" status.json; then
            exit 0
        fi
        sleep 0.2
    done
    exit 1
'
"${new_admin[@]}" backup -config "$state/policy.json" -collector-db "$state/collector.db" \
    -out "$state/newer-state" >/dev/null
"${new_admin[@]}" verify -backup "$state/newer-state" >/dev/null
unchanged=$("${new_shell[@]}" -ec 'sha256sum "$@"' check "${current_files[@]}")
if refusal=$("${new_admin[@]}" rollback -backup "$state/newer-state" -out "$state/rejected-restore" \
             -candidate "$state/pre-feature/bin/waf-server" 2>&1); then
    echo 'Prior gateway unexpectedly accepted a schema-2 collector.' >&2
    exit 1
fi
grep -Fq 'candidate does not support this collector schema' <<<"$refusal"
"${new_shell[@]}" -ec 'test ! -e rejected-restore'

"${new_admin[@]}" rollback -backup "$state/pre-feature" -out "$rollback_dir" |
    python3 -c 'import json,sys; r=json.load(sys.stdin)["result"]; assert r["prepared"] and r["check"]["compatible"]'
test "$unchanged" = "$("${new_shell[@]}" -ec 'sha256sum "$@"' check "${current_files[@]}")"

"${prior[@]}" run -d --rm --no-deps --pull never -T --name "$restored_container" \
    --entrypoint waf-server jiro -config="$rollback_dir/state/policy.json" \
    -event-db="$rollback_dir/state/events.db" -admin-token-file="$rollback_dir/private/admin-token.txt" \
    -admin=127.0.0.1:18081 -listen=127.0.0.1:18080 >/dev/null
test "$(docker inspect --format '{{.Image}}' "$restored_container")" = "$(cat "$prior_root/image-id.txt")"
restored_events=''
for ((attempt=1; attempt<=40; attempt++)); do
    if restored_events=$(read_events docker exec "$restored_container" cat "$rollback_dir/private/admin-token.txt" 2>/dev/null); then
        break
    fi
    sleep 0.25
done
test "$restored_events" = "$prior_events"
curl --disable --noproxy '*' -fsS --max-time 8 http://127.0.0.1:18080/ |
    grep -Fq 'This response came from the sample backend.'
echo 'PASS: incompatible collector downgrade rejected, prior checkpoint restored and served by its original image, candidate state preserved'
