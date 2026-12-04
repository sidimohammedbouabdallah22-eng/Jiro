#!/bin/bash
set -euo pipefail
umask 077
(( EUID == 0 )) || { echo 'Run this in an isolated Linux lab as root.' >&2; exit 2; }
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
archive=$(realpath -- "${1:?provide a Linux amd64 Jiro package}")
image_binaries=${2:-}
if [[ -n $image_binaries ]]; then image_binaries=$(realpath -- "$image_binaries"); fi
for tool in certbot pebble pebble-challtestsrv openssl curl setpriv python3 systemd-run; do
    command -v "$tool" >/dev/null || { echo "Required tool: $tool" >&2; exit 2; }
done

lab=$(mktemp -d /var/tmp/jiro-acme.XXXXXXXX)
pids=()
renewal_unit="jiro-acme-qualification-${lab##*.}"
timer_started=0
socket_unit="jiro-acme-console-${lab##*.}"
socket_installed=0
cleanup() {
    status=$?
    if (( socket_installed )); then
        if (( status != 0 )); then journalctl -q --no-pager -u "$socket_unit@*.service" -n 15 >&2 || true; fi
        systemctl stop "$socket_unit.socket" "$socket_unit@*.service" || true
        rm -f -- "/run/systemd/system/$socket_unit.socket" "/run/systemd/system/$socket_unit@.service"
        systemctl daemon-reload || true
    fi
    if (( timer_started )); then
        if (( status != 0 )); then journalctl -q --no-pager -u "$renewal_unit.service" -n 15 >&2 || true; fi
        systemctl stop "$renewal_unit.timer" "$renewal_unit.service" || true
    fi
    if (( status != 0 )); then
        for name in pebble jiro; do
            if [[ -f $lab/$name.log ]]; then tail -15 "$lab/$name.log" >&2; fi
        done
    fi
    if (( ${#pids[@]} )); then
        kill "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
    rm -rf -- "$lab"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

chmod 0755 "$lab"
cd -- "$lab"
mkdir "$lab/package"
tar -xzf "$archive" -C "$lab/package"
DESTDIR="$lab/staged" sh "$lab/package/install.sh"
bin="$lab/staged/usr/lib/openwaf"
if [[ -n $image_binaries ]]; then
    for executable in waf-server waf-admin; do
        install -m 0755 "$image_binaries/$executable" "$bin/$executable"
        cmp "$image_binaries/$executable" "$bin/$executable"
    done
    printf 'ACME gateway and administrator binary identities\n'
    sha256sum "$bin/waf-server" "$bin/waf-admin"
fi
install -d -o root -g nogroup -m 0750 "$lab/tls"
install -d -o nobody -g nogroup -m 0700 "$lab/state"
mkdir -m 0700 "$lab/ca" "$lab/www"
printf 'Jiro ACME sample\n' >"$lab/www/index.html"
od -An -N32 -tx1 /dev/urandom | tr -d ' \n' >"$lab/state/admin-token"
chown nobody:nogroup "$lab/state/admin-token"

# Hold the ports simultaneously while allocating distinct addresses.
read -r acme management dns dns_management validation gateway admin backend < <(python3 - <<'PY'
import socket
sockets = [socket.socket() for _ in range(8)]
for sock in sockets:
    sock.bind(("127.0.0.1", 0))
    sock.listen()
print(*(sock.getsockname()[1] for sock in sockets))
PY
)
openssl req -new -newkey rsa:2048 -x509 -nodes -days 2 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout "$lab/ca/server.key" -out "$lab/ca/server.pem" 2>/dev/null
cat >"$lab/ca/config.json" <<EOF
{"pebble":{"listenAddress":"127.0.0.1:$acme","managementListenAddress":"127.0.0.1:$management",
"certificate":"$lab/ca/server.pem","privateKey":"$lab/ca/server.key","httpPort":$validation,"tlsPort":5001}}
EOF
pebble-challtestsrv -dnsserver "127.0.0.1:$dns" -management "127.0.0.1:$dns_management" \
    -defaultIPv6 '' -http01 '' -https01 '' -tlsalpn01 '' -doh '' >"$lab/dns.log" 2>&1 &
pids+=("$!")
PEBBLE_VA_NOSLEEP=1 PEBBLE_AUTHZREUSE=0 PEBBLE_WFE_NONCEREJECT=0 \
    pebble -config "$lab/ca/config.json" -dnsserver "127.0.0.1:$dns" -strict=false >"$lab/pebble.log" 2>&1 &
pids+=("$!")
export REQUESTS_CA_BUNDLE="$lab/ca/server.pem"
wait_for() {
    for ((i=0; i<200; i++)); do
        if "$@"; then return 0; fi
        sleep 0.1
    done
    return 1
}
wait_for curl -fsS --noproxy '*' --cacert "$REQUESTS_CA_BUNDLE" \
    "https://localhost:$management/roots/0" -o "$lab/ca/root.pem" 2>/dev/null

lineage="$lab/certbot/live/jiro-acme"
cat >"$lab/deploy-hook" <<EOF
#!/bin/sh
exec '$bin/publish-acme-certificate' '$lineage' '$lab/tls' nogroup
EOF
chmod 0700 "$lab/deploy-hook"
certbot_args=(--non-interactive --config-dir "$lab/certbot" --work-dir "$lab/work"
    --logs-dir "$lab/log" --server "https://localhost:$acme/dir"
    --deploy-hook "$lab/deploy-hook")
hostname=shop.jiro.test
other_hostname=erp.jiro.test
certbot certonly "${certbot_args[@]}" --standalone --http-01-address 127.0.0.1 \
    --http-01-port "$validation" --agree-tos --register-unsafely-without-email \
    --cert-name jiro-acme -d "$hostname" -d "$other_hostname"

old_version=$(readlink "$lab/tls/current")
[[ $(stat -Lc '%U:%G:%a' "$lab/tls/current/privkey.pem") == root:nogroup:640 ]]
setpriv --reuid nobody --regid nogroup --clear-groups test -r "$lab/tls/current/privkey.pem"
if setpriv --reuid nobody --regid nogroup --clear-groups test -w "$lab/tls/current/privkey.pem"; then
    echo 'Service user can write the key.' >&2
    exit 1
fi
python3 - "$root/deploy/compose/demo-policy.json" "$lab/state/policy.json" "$backend" <<'PY'
import json
import sys
with open(sys.argv[1]) as source:
    policy = json.load(source)
policy["upstream"] = "http://127.0.0.1:" + sys.argv[3]
with open(sys.argv[2], "w") as destination:
    json.dump(policy, destination)
PY
chown nobody:nogroup "$lab/state/policy.json"
python3 -m http.server "$backend" --bind 127.0.0.1 --directory "$lab/www" >"$lab/backend.log" 2>&1 &
pids+=("$!")
OPENWAF_CERTBOT_SOCKET="$lab/console.sock" setpriv --reuid nobody --regid nogroup --clear-groups "$bin/waf-server" \
    -config="$lab/state/policy.json" -admin-token-file="$lab/state/admin-token" \
    -admin="127.0.0.1:$admin" -listen="127.0.0.1:$gateway" \
    -tls-cert="$lab/tls/current/fullchain.pem" -tls-key="$lab/tls/current/privkey.pem" \
    -tls-hostnames="$hostname,$other_hostname" -tls-reload-interval=1s >"$lab/jiro.log" 2>&1 &
gateway_pid=$!
pids+=("$gateway_pid")

route() {
    "$bin/waf-admin" check-route -url "https://$1:$gateway/" -frontend-ip 127.0.0.1 \
        -ca-file "$lab/ca/root.pem" -body-contains 'Jiro ACME sample' >/dev/null 2>&1
}
fingerprint() {
    openssl x509 -in "$1" -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'
}
active_fingerprint() {
    printf 'header = "Authorization: Bearer %s"\n' "$(<"$lab/state/admin-token")" |
        curl -fsS --noproxy '*' --config - "http://127.0.0.1:$admin/api/v1/certificates" |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["sha256"])'
}
wait_for route "$hostname"
route "$other_hostname"
old_fingerprint=$(fingerprint "$lab/tls/current/fullchain.pem")
[[ $(active_fingerprint) == "$old_fingerprint" ]]
(
    while [[ ! -f $lab/stop-probe ]]; do
        route "$hostname"
        printf '.\n' >>"$lab/probes"
        sleep 0.2
    done
) &
probe_pid=$!
pids+=("$probe_pid")
systemd-run --quiet --unit="$renewal_unit" --on-active=1s --timer-property=AccuracySec=1s \
    --property=Type=oneshot --property=RemainAfterExit=yes \
    --setenv="REQUESTS_CA_BUNDLE=$REQUESTS_CA_BUNDLE" \
    "$(command -v certbot)" renew "${certbot_args[@]}" --cert-name jiro-acme \
    --force-renewal --new-key --no-random-sleep-on-renew
timer_started=1
wait_for systemctl is-active --quiet "$renewal_unit.service"
new_version=$(readlink "$lab/tls/current")
new_fingerprint=$(fingerprint "$lab/tls/current/fullchain.pem")
[[ $new_version != "$old_version" && $new_fingerprint != "$old_fingerprint" ]]
if cmp -s "$lab/tls/$old_version/privkey.pem" "$lab/tls/current/privkey.pem"; then
    echo 'Renewal did not rotate the private key.' >&2
    exit 1
fi
new_is_active() { [[ $(active_fingerprint) == "$new_fingerprint" ]]; }
wait_for new_is_active
touch "$lab/stop-probe"
wait "$probe_pid"
test "$(wc -l <"$lab/probes")" -ge 3
kill -0 "$gateway_pid"
route "$hostname"
route "$other_hostname"
served_fingerprint=$(openssl s_client -connect "127.0.0.1:$gateway" -servername "$hostname" \
    -verify_hostname "$hostname" -verify_return_error -CAfile "$lab/ca/root.pem" </dev/null 2>/dev/null |
    openssl x509 -noout -fingerprint -sha256 | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f')
[[ $served_fingerprint == "$new_fingerprint" ]]
python3 - "$lab/state/policy.json.audit.jsonl" "$old_fingerprint" "$new_fingerprint" <<'PY'
import json
import sys
with open(sys.argv[1]) as journal:
    records = [json.loads(line) for line in journal]
for fingerprint in sys.argv[2:]:
    assert {r["outcome"] for r in records
            if r["operation"] == "certificate.activate" and r.get("resource") == fingerprint} >= {"intent", "success"}
PY

# An unrelated lineage, repeat publication and a torn pair must preserve current.
RENEWED_LINEAGE="$lab/unrelated" "$lab/deploy-hook"
RENEWED_LINEAGE="$lineage" "$lab/deploy-hook"
mkdir "$lab/mismatched"
cp "$lab/tls/current/fullchain.pem" "$lab/mismatched/fullchain.pem"
cp "$lab/tls/$old_version/privkey.pem" "$lab/mismatched/privkey.pem"
if RENEWED_LINEAGE="$lab/mismatched" "$bin/publish-acme-certificate" "$lab/mismatched" "$lab/tls" nogroup; then
    echo 'The publication hook accepted a mismatched pair.' >&2
    exit 1
fi
[[ $(readlink "$lab/tls/current") == "$new_version" ]]
[[ $(find "$lab/tls" -maxdepth 1 -type d -name 'cert-*' | wc -l) == 2 ]]
route "$hostname"
for version in "$old_version" "$new_version"; do
    ln -s "$version" "$lab/tls/.rollback"
    mv -Tf "$lab/tls/.rollback" "$lab/tls/current"
    expected_fingerprint=$(fingerprint "$lab/tls/current/fullchain.pem")
    selected_is_active() { [[ $(active_fingerprint) == "$expected_fingerprint" ]]; }
    wait_for selected_is_active
    route "$hostname"
done
kill -0 "$gateway_pid"
printf 'PASS: Certbot HTTP-01 issuance and scheduled key rotation, two verified hostnames, %s uninterrupted probes, durable activation audit, idempotence, failed-pair isolation and live rollback\n' "$(wc -l <"$lab/probes")"

# Start the packaged socket and worker with fixture-only locations and lineage.
cat >"$lab/console-certbot" <<EOF
#!/bin/bash
export REQUESTS_CA_BUNDLE='$REQUESTS_CA_BUNDLE'
force=()
if [[ -f '$lab/force-console-renewal' ]]; then force=(--force-renewal --new-key); fi
exec '$(command -v certbot)' "\$@" "\${force[@]}" --config-dir '$lab/certbot' \
    --work-dir '$lab/work' --logs-dir '$lab/log' --server 'https://localhost:$acme/dir'
EOF
chmod 0700 "$lab/console-certbot"
cat >"$lab/console.env" <<EOF
JIRO_CERTBOT_BINARY=$lab/console-certbot
JIRO_CERTBOT_LINEAGE=$lineage
JIRO_CERTBOT_TLS_DIR=$lab/tls
JIRO_CERTBOT_TLS_GROUP=nogroup
EOF
socket_installed=1
sed -e "s|^ListenStream=.*|ListenStream=$lab/console.sock|" -e 's/^SocketGroup=.*/SocketGroup=nogroup/' \
    "$lab/staged/usr/lib/systemd/system/openwaf-certbot.socket" >"/run/systemd/system/$socket_unit.socket"
sed -e "s|^EnvironmentFile=.*|EnvironmentFile=$lab/console.env|" -e "s|^ExecStart=.*|ExecStart=$bin/check-certbot-renewal|" \
    "$lab/staged/usr/lib/systemd/system/openwaf-certbot@.service" >"/run/systemd/system/$socket_unit@.service"
systemctl daemon-reload
systemctl start "$socket_unit.socket"
console_renewal() {
    printf 'header = "Authorization: Bearer %s"\n' "$(<"$lab/state/admin-token")" |
        curl -fsS --noproxy '*' --config - "$@" "http://127.0.0.1:$admin/api/v1/certificates/renewal"
}
renewal_state() {
    console_renewal | python3 -c 'import json, sys; print(json.load(sys.stdin)["state"])'
}
request_console_renewal() {
    console_renewal -H 'Content-Type: application/json' -d '{}' |
        python3 -c 'import json, sys; assert json.load(sys.stdin)["state"] == "checking"'
}
request_console_renewal
not_due() { [[ $(renewal_state) == not_due ]]; }
wait_for not_due
[[ $(active_fingerprint) == "$new_fingerprint" ]]
sleep 30
touch "$lab/force-console-renewal"
request_console_renewal
renewed() { [[ $(renewal_state) == renewed ]]; }
wait_for renewed
[[ $(active_fingerprint) == "$(fingerprint "$lab/tls/current/fullchain.pem")" ]]
[[ $(active_fingerprint) != "$new_fingerprint" ]]
route "$hostname"
route "$other_hostname"
kill -0 "$gateway_pid"
python3 - "$lab/state/policy.json.audit.jsonl" <<'PY'
import json
import sys
with open(sys.argv[1]) as journal:
    records = [json.loads(line) for line in journal]
successful = {r["operation"] for r in records if r["outcome"] == "success"}
assert {"certificate.renew.not_due", "certificate.renew.renewed"} <= successful
PY
echo 'PASS: dashboard API and packaged socket report not due and confirm live renewal'
