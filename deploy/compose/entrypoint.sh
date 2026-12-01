#!/bin/sh
set -eu
umask 077

state=/var/lib/jiro
if [ ! -w "$state" ]; then
    echo "Jiro needs writable state at $state for UID 10001." >&2
    exit 1
fi

# Publish a complete file without replacing credentials or policy on restart.
seed() {
    target=$1
    shift
    if [ -e "$target" ]; then
        return
    fi
    staged=$(mktemp "$state/.init.XXXXXX")
    trap 'rm -f -- "$staged"' EXIT
    "$@" > "$staged"
    if ! ln "$staged" "$target" 2>/dev/null && [ ! -f "$target" ]; then
        echo "Could not initialize $target." >&2
        exit 1
    fi
    rm -f -- "$staged"
    trap - EXIT
}

random_token() {
    token=$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')
    [ "${#token}" -eq 64 ]
    printf '%s\n' "$token"
}

# Custom invocations can supply their own credential file without creating
# a second bootstrap secret. The image and Compose demo use this state path.
for option in "$@"; do
    if [ "$option" = "-admin-token-file=$state/admin-token" ]; then
        seed "$state/admin-token" random_token
        break
    fi
done
if [ "${JIRO_DEMO:-0}" = 1 ]; then
    seed "$state/policy.json" cat /etc/jiro/demo-policy.json
fi

exec waf-server "$@"
