#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Runs inside a throwaway container. Installs the gateway and the guard side by
# side only to test the installers. Never do that on a real server.
set -u
fails=0
pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; echo "      got: ${2:0:900}"; fails=$((fails + 1)); }
check() { local n=$1; shift; local o; if o=$("$@" 2>&1); then pass "$n"; else fail "$n" "$o"; fi; }
aud=$(printf 'ab%.0s' $(seq 32))
cp /src/cooperpear-gateway /root/gw

sh /src/snapshot.sh > /root/before
echo mine > /etc/logrotate.d/cooperpear-gateway
args=(-yes -host mcp.example.com -team example-team.cloudflareaccess.com -audience "$aud" -emails will@example.com)
out=$(/root/gw install "${args[@]}" 2>&1); [ "$(cat /etc/logrotate.d/cooperpear-gateway)" = mine ] && ! id cooperpear-gateway >/dev/null 2>&1 && pass "it stops at a file that is not ours" || fail "it stops at a file that is not ours" "$out"
rm /etc/logrotate.d/cooperpear-gateway
out=$(printf 'mcp.example.com\nexample-team.cloudflareaccess.com\n%s\nwill@example.com\n\nno\n' "$aud" | /root/gw install 2>&1)
grep -q 'nothing was changed' <<<"$out" && pass "it asks before changing anything" || fail "it asks before changing anything" "$out"
sh /src/snapshot.sh | diff /root/before - >/dev/null && pass "a no changes nothing" || fail "a no changes nothing" ""

out=$(printf 'mcp.example.com\nexample-team.cloudflareaccess.com\n%s\nwill@example.com\n\nyes\n' "$aud" | /root/gw install 2>&1) && pass "guided install" || fail "guided install" "$(tail -15 <<<"$out"; journalctl -u cooperpear-gateway -n 10 --no-pager)"
grep -q 'PRIVATE KEY' <<<"$out" && fail "the key is not shown" "" || pass "the key is not shown"
grep -Eq "cooperpear-guard install -from [0-9.]+ -key 'ssh-ed25519 " <<<"$out" && pass "it shows how to add a server" || fail "it shows how to add a server" "$(tail -12 <<<"$out")"
check "the service runs" systemctl is-active cooperpear-gateway
check "the settings pass their own check" cooperpear-gateway check
cooperpear-gateway status | grep -q '^Locked' && pass "it starts locked" || fail "it starts locked" "$(cooperpear-gateway status)"
[ "$(stat -c '%U:%G %a' /etc/cooperpear-gateway/ssh_key)" = "root:cooperpear-gateway 440" ] && pass "key owner and mode" || fail "key owner and mode" "$(stat -c '%U:%G %a' /etc/cooperpear-gateway/ssh_key)"
su -s /bin/sh nobody -c 'cat /etc/cooperpear-gateway/ssh_key' >/dev/null 2>&1 && fail "others cannot read the key" "" || pass "others cannot read the key"
su -s /bin/sh cooperpear-gateway -c 'echo x >> /etc/cooperpear-gateway/config.json || echo x >> /etc/cooperpear-gateway/lock' >/dev/null 2>&1 && fail "the service user cannot change its settings" "" || pass "the service user cannot change its settings"
code=$(bash -c 'exec 3<>/dev/tcp/127.0.0.1/8717; printf "POST /mcp HTTP/1.1\r\nHost: mcp.example.com\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}" >&3; head -1 <&3')
grep -Eq ' 40[13] ' <<<"$code" && pass "a request with no token is refused" || fail "a request with no token is refused" "$code"
out=$(ss -Hltn | awk '{print $4}' | grep 8717); [ "$out" = "127.0.0.1:8717" ] && pass "it listens on localhost only" || fail "it listens on localhost only" "$out"

sum=$(sha256sum /etc/cooperpear-gateway/*)
out=$(cooperpear-gateway install -yes 2>&1); grep -q 'Nothing to change' <<<"$out" && pass "a second install changes nothing" || fail "a second install changes nothing" "$out"
cp /root/gw /root/newer; echo >> /root/newer
out=$(/root/newer install -yes 2>&1); grep -q '1. Replace /usr/local/bin/cooperpear-gateway' <<<"$out" && ! grep -q ' 3\. ' <<<"$out" && pass "an upgrade changes only the program" || fail "an upgrade changes only the program" "$out"
[ "$sum" = "$(sha256sum /etc/cooperpear-gateway/*)" ] && pass "the upgrade kept the settings, key and lock" || fail "the upgrade kept the settings, key and lock" ""
check "the service runs after the upgrade" systemctl is-active cooperpear-gateway
bash /src/fake-release.sh v9.9.9
out=$(echo no | cooperpear-gateway update 2>&1); grep -q 'nothing was changed' <<<"$out" && cooperpear-gateway version | grep -q dev && pass "an update asks first" || fail "an update asks first" "$out"
out=$(cooperpear-gateway update -yes 2>&1); [ "$(cooperpear-gateway version)" = "cooperpear-gateway v9.9.9" ] && systemctl is-active --quiet cooperpear-gateway && [ "$sum" = "$(sha256sum /etc/cooperpear-gateway/*)" ] && [ ! -e /var/lib/cooperpear-update ] && pass "one command updates the gateway and keeps its settings" || fail "one command updates the gateway and keeps its settings" "$out"
bash /src/fake-release.sh off
# Systemd counts quick restarts, and this test makes many.
systemctl reset-failed cooperpear-gateway
check "logrotate accepts its file" logrotate -d /etc/logrotate.d/cooperpear-gateway
logrotate -f /etc/logrotate.d/cooperpear-gateway && [ -e /var/log/cooperpear-gateway/audit.jsonl.1 ] && pass "the audit log rotates" || fail "the audit log rotates" "$(ls -l /var/log/cooperpear-gateway)"

out=$(cooperpear-gateway install -yes -approve-host approve.example.com -approve-audience "$aud" 2>&1) && fail "approvals cannot share the audience" "$out" || pass "approvals cannot share the audience"
other=$(printf 'cd%.0s' $(seq 32))
out=$(cooperpear-gateway install -yes -approve-host approve.example.com -approve-audience "$other" 2>&1) && pass "approvals can be turned on later" || fail "approvals can be turned on later" "$out"
sleep 1
out=$(ss -Hltn | awk '{print $4}' | grep 8718); [ "$out" = "127.0.0.1:8718" ] && pass "the approval page listens on localhost only" || fail "the approval page listens on localhost only" "$out $(journalctl -u cooperpear-gateway -n 5 --no-pager)"
code=$(bash -c 'exec 3<>/dev/tcp/127.0.0.1/8718; printf "GET / HTTP/1.1\r\nHost: approve.example.com\r\nConnection: close\r\n\r\n" >&3; head -1 <&3')
grep -q ' 403 ' <<<"$code" && pass "the approval page needs a sign-in" || fail "the approval page needs a sign-in" "$code"

[ "$(stat -c '%U:%G %a' /var/lib/cooperpear-gateway)" = "cooperpear-gateway:cooperpear-gateway 750" ] && pass "settings folder owner and mode" || fail "settings folder owner and mode" "$(ls -ld /var/lib/cooperpear-gateway)"
su -s /bin/sh cooperpear-gateway -c 'echo "{\"servers\":[]}" > /var/lib/cooperpear-gateway/settings.json' && pass "the service can save settings" || fail "the service can save settings" ""

token=$(printf 'tk%.0s' $(seq 20)); hb=(-alert-account "$(printf 'ab%.0s' $(seq 16))" -alert-from cooperpear@example.com)
sum=$(sha256sum /etc/cooperpear-gateway/*)
out=$(cooperpear-gateway install -yes "${hb[@]}" 2>&1) && fail "the heartbeat needs a token" "$out" || pass "the heartbeat needs a token"
[ "$sum" = "$(sha256sum /etc/cooperpear-gateway/*)" ] && pass "without one nothing changes" || fail "without one nothing changes" ""
echo not-a-token > /etc/cooperpear-gateway/email_token
out=$(cooperpear-gateway install -yes "${hb[@]}" 2>&1); grep -q 'email_token.*nothing was changed' <<<"$out" && ! grep -q 'not-a-token' <<<"$out" && pass "a bad token file is refused" || fail "a bad token file is refused" "$out"
check "the service still runs after that" systemctl is-active cooperpear-gateway
rm /etc/cooperpear-gateway/email_token
out=$(printf '%s\nyes\n' "$token" | cooperpear-gateway install "${hb[@]}" 2>&1) && pass "the heartbeat can be turned on later" || fail "the heartbeat can be turned on later" "$out"
grep -q "$token" <<<"$out" && fail "the token is not shown" "" || pass "the token is not shown"
[ "$(stat -c '%U:%G %a' /etc/cooperpear-gateway/email_token)" = "root:cooperpear-gateway 440" ] && pass "token owner and mode" || fail "token owner and mode" "$(ls -l /etc/cooperpear-gateway)"
check "the service runs with the heartbeat on" systemctl is-active cooperpear-gateway
check "the settings with a heartbeat pass their own check" cooperpear-gateway check
out=$(cooperpear-gateway install -yes 2>&1); grep -q 'Nothing to change' <<<"$out" && pass "an install after that changes nothing" || fail "an install after that changes nothing" "$out"

# A program built on Windows once wrote its files with CRLF line endings.
files=(/etc/systemd/system/cooperpear-gateway.service /etc/logrotate.d/cooperpear-gateway)
sed -i 's/$/\r/' "${files[@]}"
cooperpear-gateway install -yes >/dev/null 2>&1; grep -q $'\r' "${files[@]}" && fail "an install repairs CRLF line endings" "$(grep -lr $'\r' "${files[@]}")" || pass "an install repairs CRLF line endings"
check "the service runs after that" systemctl is-active cooperpear-gateway

out=$(printf 'not-a-token\nyes\n' | cooperpear-gateway install -session-url https://api.anthropic.com/v1/claude_code/routines/trig_01Example/fire 2>&1) && fail "a wrong session token is refused" "$out" || pass "a wrong session token is refused"
systemctl reset-failed cooperpear-gateway
out=$(printf 'sk-ant-oat01-%s\nyes\n' "$token" | cooperpear-gateway install -session-url https://api.anthropic.com/v1/claude_code/routines/trig_01Example/fire 2>&1) && ! grep -q "$token" <<<"$out" && pass "sessions can be turned on, and the token is not shown" || fail "sessions can be turned on, and the token is not shown" "$(tail -n 3 <<<"$out"; journalctl -u cooperpear-gateway -n 4 --no-pager)"
[ "$(stat -c '%U:%G %a' /etc/cooperpear-gateway/session_token)" = "root:cooperpear-gateway 440" ] && pass "session token owner and mode" || fail "session token owner and mode" "$(ls -l /etc/cooperpear-gateway)"
check "the service runs with sessions on" systemctl is-active cooperpear-gateway

# The command it prints must work as it stands.
cp /src/cooperpear-guard /root/cooperpear-guard
line=$(cooperpear-gateway server invite | grep 'cooperpear-guard install' | sed 's/^ *sudo //')
out=$(cd /root && eval "printf '2\nshow\nno\n' | $line" 2>&1); grep -q 'up to this limit: allowlist' <<<"$out" && grep -q '"mode": "allowlist"' <<<"$out" && grep -q 'nothing was changed' <<<"$out" && [ ! -e /etc/cooperpear ] && pass "the guard's installer asks for the limit" || fail "the guard's installer asks for the limit" "$(tail -8 <<<"$out")"
out=$(cd /root && eval "$line -yes -limit shell" 2>&1) && pass "the printed command installs the guard" || fail "the printed command installs the guard" "$out"
grep -Eq 'server add -fingerprint SHA256:[A-Za-z0-9+/]{43} NAME ADDRESS' <<<"$out" && pass "the guard prints the way back" || fail "the guard prints the way back" "$(tail -8 <<<"$out")"
cooperpear-guard uninstall -yes >/dev/null 2>&1

touch /root/not-a-log && chown nobody /root/not-a-log
su -s /bin/sh cooperpear-gateway -c 'ln -s /root/not-a-log /var/log/cooperpear-gateway/link'
out=$(cooperpear-gateway uninstall -yes -keep-logs 2>&1) || fail "uninstall with -keep-logs" "$out"
[ -s /var/log/cooperpear-gateway/audit.jsonl.1 ] && [ -z "$(find /var/log/cooperpear-gateway ! -user root -o ! -group root)" ] && pass "a kept log belongs to root" || fail "a kept log belongs to root" "$(ls -ln /var/log/cooperpear-gateway)"
[ "$(stat -c %U /root/not-a-log)" = nobody ] && pass "links in the log folder are not followed" || fail "links in the log folder are not followed" ""
out=$(/root/gw install "${args[@]}" 2>&1) && systemctl is-active --quiet cooperpear-gateway && pass "install again over a kept log" || fail "install again over a kept log" "$(tail -5 <<<"$out")"
out=$(cooperpear-gateway uninstall -yes 2>&1) || fail "uninstall" "$out"
sh /src/snapshot.sh > /root/after
diff /root/before /root/after > /tmp/left && pass "uninstall leaves nothing behind" || fail "uninstall leaves nothing behind" "$(cat /tmp/left)"

echo
if [ $fails -eq 0 ]; then echo "All checks passed."; else echo "$fails checks failed."; exit 1; fi
