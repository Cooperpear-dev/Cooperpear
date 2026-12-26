#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Checks a live server that is in read-only mode, from the gateway, with the
# gateway's own key. Run as root on the gateway: ssh-checks.sh NAME
# It changes nothing on the server, apart from new lines in its audit log.
# Run it only against your own servers.
set -u
[ "$(id -u)" = 0 ] && [ $# = 1 ] || { echo "Usage, as root on the gateway: $0 NAME" >&2; exit 2; }
etc=/etc/cooperpear-gateway
# Prints one field of the named server from the gateway's list.
field() { awk -v name="$1" -v key="\"$2\":" '$1 == "\"name\":" { here = ($2 == "\"" name "\",") } here && $1 == key { sub(/^[^:]*: */, ""); gsub(/[",]/, ""); print; exit }' $etc/servers.json; }
address=$(field "$1" address) port=$(field "$1" port) host_key=$(field "$1" host_key)
[ -n "$address" ] && [ -n "$port" ] && [ -n "$host_key" ] || { echo "There is no server called $1." >&2; exit 2; }

# ssh wants a key only root can read, so it gets a copy in memory for a moment.
dir=$(mktemp -d /dev/shm/cooperpear-XXXXXX) && trap 'rm -rf "$dir"' EXIT || exit 2
install -m 600 $etc/ssh_key "$dir/key"
echo "target $host_key" > "$dir/known"
options=(-F none -i "$dir/key" -p "$port" -o HostKeyAlias=target -o UserKnownHostsFile="$dir/known" -o StrictHostKeyChecking=yes
  -o IdentitiesOnly=yes -o IdentityAgent=none -o BatchMode=yes -o ConnectTimeout=10 -o LogLevel=INFO)
to() { timeout 60 ssh "${options[@]}" "$@" 2>&1; }
ask() { echo "{\"v\":1,\"id\":\"live\",\"actor\":\"live-check\",$1}" | to -T "cooperpear@$address"; }

fails=0
pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; echo "      got: ${2:0:500}"; fails=$((fails + 1)); }
denied() { local out; out=$(ask "$2"); grep -q '"code":"denied"' <<<"$out" && pass "$1" || fail "$1" "$out"; }

out=$(ask '"op":"info"')
grep -q '"mode":"read-only"' <<<"$out" || { echo "FAIL  the guard does not answer in read-only mode, so nothing else was tried"; echo "      got: ${out:0:500}"; exit 1; }
pass "the guard answers, in read-only mode"
denied "it refuses a free command" '"op":"run_command","command":"id"'
denied "it refuses a named action" '"op":"run_action","action":"live-check"'
denied "it refuses a job" '"op":"start_job","command":"id"'
denied "it refuses the password file" '"op":"read_file","path":"/etc/shadow"'
denied "it refuses its own policy" '"op":"read_file","path":"/etc/cooperpear/guard.json"'
out=$(ask '"op":"read_file","path":"/var/log/../../etc/shadow"'); grep -q '"code":"bad_request"' <<<"$out" && pass "it refuses a path with .." || fail "it refuses a path with .." "$out"
# These must fail for the right reason. A dropped connection proves nothing.
blocked() {
  local name=$1 bad=$2 out=$3
  if grep -Eqi 'connection (reset|refused|timed out)|permission denied|verification failed|unprotected' <<<"$out"; then fail "$name (could not connect)" "$out"
  elif grep -Eq "$bad" <<<"$out"; then fail "$name" "$out"
  else pass "$name"; fi
}
blocked "a command given to ssh does not run" 'uid=' "$(to -T "cooperpear@$address" 'id' </dev/null)"
out=$(to -tt "cooperpear@$address" </dev/null); grep -qi 'PTY allocation request failed' <<<"$out" && pass "it gives no terminal" || fail "it gives no terminal" "$out"
blocked "it forwards no ports" '^SSH-' "$(to -W "127.0.0.1:$port" "cooperpear@$address" </dev/null)"
blocked "it serves no files over sftp" 'etc' "$(printf 'ls /\n' | timeout 60 sftp "${options[@]/#-p/-P}" -b - "cooperpear@$address" 2>&1)"

echo
if [ $fails -eq 0 ]; then echo "All checks passed."; else echo "$fails checks failed."; exit 1; fi
