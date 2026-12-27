#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Runs inside the throwaway container and drives the guard through real SSH.
set -u
fails=0
SSH=(ssh -i /root/lab_key -o BatchMode=yes -o StrictHostKeyChecking=accept-new -o LogLevel=ERROR)
to=cooperpear@127.0.0.1
pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; echo "      got: ${2:0:600}"; fails=$((fails + 1)); }
ask() { printf '{"v":1,"id":"t","actor":"will@example.com",%s}' "$1" | "${SSH[@]}" $to guard 2>&1; }
# want NAME REQUEST JQ-TEST
want() { local r; r=$(ask "$2"); if jq -e "$3" >/dev/null 2>&1 <<<"$r"; then pass "$1"; else fail "$1" "$r"; fi; }
cmd() { jq -cn --arg c "$1" '{op:"run_command",command:$c}' | sed 's/^{//;s/}$//'; }
mode() {
  sed "s/MODE/$1/" /src/policy.json > /etc/cooperpear/guard.json
  chown root:cooperpear /etc/cooperpear/guard.json; chmod 0640 /etc/cooperpear/guard.json
  if out=$(cooperpear-guard apply -yes 2>&1); then pass "apply $1"; else fail "apply $1" "$out"; fi
}

echo "== install"
chmod 2775 /usr/local/bin
out=$(/src/cooperpear-guard install -yes 2>&1); grep -q 'can write to /usr/local/bin' <<<"$out" && pass "refuse a program folder others can write to" || fail "refuse a program folder others can write to" "$out"
chmod g-ws /usr/local/bin
out=$(cooperpear-guard install -yes 2>&1); grep -q 'Nothing to change' <<<"$out" && pass "a second install changes nothing" || fail "a second install changes nothing" "$out"
out=$(echo no | cooperpear-guard uninstall 2>&1); [ -e /etc/cooperpear/installed ] && grep -q 'nothing was changed' <<<"$out" && pass "uninstall asks first" || fail "uninstall asks first" "$out"
want "a new install is read-only" '"op":"info"' '.info.mode == "read-only" and .info.read_paths == []'
for u in cooperpear cooperpear-run; do su -s /bin/sh $u -c 'command -v crontab >/dev/null && echo "* * * * * id" | crontab -' >/dev/null 2>&1 && fail "$u cannot use cron" "" || pass "$u cannot use cron"; done
[ "$(id -Gn cooperpear) $(id -Gn cooperpear-run)" = "cooperpear cooperpear-run" ] && pass "no extra groups" || fail "no extra groups" "$(id cooperpear; id cooperpear-run)"

echo "== read-only"
mode read-only
want "info" '"op":"info"' '.info.mode == "read-only" and .info.actions == []'
want "status" '"op":"status"' '.status.services[0].state == "active" and .status.memory_total_bytes > 0'
want "read a file" '"op":"read_file","path":"/srv/app/app.log"' '.text.content == "hello from the app\n"'
want "refuse .env" '"op":"read_file","path":"/srv/app/.env"' '.error.code == "denied"'
want "refuse the policy file" '"op":"read_file","path":"/etc/cooperpear/guard.json"' '.error.code == "denied"'
want "read a log" '"op":"read_logs","source":"demo"' '.text.content | contains("demo started")'
want "refuse an action" '"op":"run_action","action":"restart-demo"' '.error.code == "denied"'
want "refuse a command" "$(cmd id)" '.error.code == "denied"'

echo "== allowlist"
mode allowlist
before=$(systemctl show -p MainPID --value demo.service)
want "restart a service" '"op":"run_action","action":"restart-demo"' '.run.exit_code == 0'
[ "$before" != "$(systemctl show -p MainPID --value demo.service)" ] && pass "the service did restart" || fail "the service did restart" "$before"
want "stop a hung root action" '"op":"run_action","action":"slow-root"' '.run.timed_out == true and .run.duration_ms < 8000'
sleep 4
pgrep -f 'sleep 97531' >/dev/null && fail "the hung root action is gone" "$(pgrep -af 97531)" || pass "the hung root action is gone"
want "refuse a command" "$(cmd id)" '.error.code == "denied"'
ask '"op":"start_job","action":"slow-job"' >/dev/null; sleep 1
pgrep -f 'sleep 97531' >/dev/null && pass "a root job is running" || fail "a root job is running" none
cooperpear-guard lock; sleep 4
pgrep -f 'sleep 97531' >/dev/null && fail "lock stops a root job" "$(pgrep -af 97531)" || pass "lock stops a root job"
cooperpear-guard unlock
su -s /bin/sh cooperpear -c 'sudo -n /usr/local/bin/cooperpear-guard lock' >/dev/null 2>&1 && fail "sudo allows only the listed words" "" || pass "sudo allows only the listed words"

echo "== allow"
mkdir -p /srv/more; echo hello > /srv/more/a.txt; chmod 755 /srv/more
want "a new folder is refused at first" '"op":"read_file","path":"/srv/more/a.txt"' '.error.code == "denied"'
out=$(echo no | cooperpear-guard allow -folder /srv/more 2>&1); grep -q 'nothing was changed' <<<"$out" && ! grep -q /srv/more /etc/cooperpear/guard.json && pass "allow asks first" || fail "allow asks first" "$out"
out=$(cooperpear-guard allow -folder /srv/more -log cron.service -yes 2>&1) && pass "allow a folder and a log" || fail "allow a folder and a log" "$out"
want "the new folder works at once" '"op":"read_file","path":"/srv/more/a.txt"' '.text.content == "hello\n"'
want "the new log works at once" '"op":"read_logs","source":"cron"' '.error == null'
for bad in "-folder /" "-folder /srv/none" "-folder /root/.ssh" "-log *.service" "-log cron" ""; do
  before=$(sha256sum /etc/cooperpear/guard.json)
  cooperpear-guard allow $bad -yes >/dev/null 2>&1 && fail "refuse allow $bad" "" || { [ "$before" = "$(sha256sum /etc/cooperpear/guard.json)" ] && pass "refuse allow $bad" || fail "refuse allow $bad" "the policy changed"; }
done
su -s /bin/sh cooperpear -c '/usr/local/bin/cooperpear-guard allow -folder /srv -yes || sudo -n /usr/local/bin/cooperpear-guard allow -folder /srv -yes' >/dev/null 2>&1 && fail "the guard's own user cannot allow a folder" "" || pass "the guard's own user cannot allow a folder"

echo "== allow an action"
cat > /opt/publish <<'U'
#!/bin/sh
echo "published by $(id -un) with $# arguments: $1"
U
chmod 755 /opt/publish; cp /opt/publish /srv/more/loose; chmod 777 /srv/more/loose
add() { cooperpear-guard allow -action publish -title 'Put it live' "$@" 2>&1; }
out=$(echo no | add -sudo -- /opt/publish 'a  b' '$(id)'); grep -q 'nothing was changed' <<<"$out" && grep -qF '"/opt/publish" "a  b" "$(id)"' <<<"$out" && grep -q 'as root' <<<"$out" && ! grep -q publish /etc/cooperpear/guard.json && pass "allow an action shows it and asks first" || fail "allow an action shows it and asks first" "$out"
want "an action nobody allowed is refused" '"op":"run_action","action":"publish"' '.error != null'
out=$(echo yes | add -sudo -- /opt/publish 'a  b' '$(id)') && pass "allow an action" || fail "allow an action" "$out"
want "the new action works at once, as root, with its arguments untouched" '"op":"run_action","action":"publish"' '.run.output == "published by root with 2 arguments: a  b\n"'
out=$(add -yes -sudo -- /opt/publish 'a  b' '$(id)'); grep -q 'Nothing to change' <<<"$out" && pass "the same action again changes nothing" || fail "the same action again changes nothing" "$out"
out=$(add -yes -sudo -always-ask -- /opt/publish 'a  b' '$(id)') && grep -q '"always_ask": true' /etc/cooperpear/guard.json && pass "mark the action to always ask" || fail "mark the action to always ask" "$out"
want "a marked action is refused without an approval" '"op":"run_action","action":"publish"' '.error.code == "denied"'
refuse() {
  local what=$1 before; shift
  before=$(sha256sum /etc/cooperpear/guard.json)
  cooperpear-guard allow -yes "$@" >/dev/null 2>&1 && fail "refuse $what" "" || { [ "$before" = "$(sha256sum /etc/cooperpear/guard.json)" ] && pass "refuse $what" || fail "refuse $what" "the policy changed"; }
}
refuse "taking the mark off" -action publish -title "Put it live" -sudo -- /opt/publish "a  b" '$(id)'
refuse "another action with the same name" -action publish -title T -- /bin/true
refuse "a program others can change" -action loose -title T -- /srv/more/loose
refuse "a program that is not there" -action none -title T -- /usr/local/bin/none
refuse "an action without --" -action a -title T /bin/true
refuse "an action without a program" -action a -title T --
refuse "a title without an action" -title T -folder /srv/more
out=$(echo no | cooperpear-guard allow -action a -title T -sudo -- /bin/sh /srv/more/loose 2>&1); grep -q 'Warning: users other than root can change "/srv/more/loose"' <<<"$out" && pass "warn about a script others can change" || fail "warn about a script others can change" "$out"
su -s /bin/sh cooperpear -c '/usr/local/bin/cooperpear-guard allow -yes -action a -title T -- /bin/true || sudo -n /usr/local/bin/cooperpear-guard allow -yes -action a -title T -- /bin/true' >/dev/null 2>&1 && fail "the guard's own user cannot allow an action" "" || pass "the guard's own user cannot allow an action"

echo "== limit"
sum=$(jq -S 'del(.mode)' /etc/cooperpear/guard.json)
out=$(echo no | cooperpear-guard limit shell 2>&1); grep -q 'nothing was changed' <<<"$out" && [ "$(jq -r .mode /etc/cooperpear/guard.json)" = allowlist ] && pass "limit asks first" || fail "limit asks first" "$out"
out=$(cooperpear-guard limit root -yes 2>&1) && fail "refuse a made-up limit" "$out" || pass "refuse a made-up limit"
out=$(cooperpear-guard limit shell -yes 2>&1) && pass "raise the limit" || fail "raise the limit" "$out"
want "the new limit works at once" "$(cmd 'id -un')" '.run.output == "cooperpear-run\n"'
out=$(cooperpear-guard limit read-only -yes 2>&1) && pass "lower the limit" || fail "lower the limit" "$out"
want "a lower limit works at once" "$(cmd id)" '.error.code == "denied"'
grep -q 'shell-exec\|run-action' /etc/sudoers.d/cooperpear && fail "lowering removes the sudo rules" "$(cat /etc/sudoers.d/cooperpear)" || pass "lowering removes the sudo rules"
[ "$sum" = "$(jq -S 'del(.mode)' /etc/cooperpear/guard.json)" ] && [ "$(stat -c '%U:%G %a' /etc/cooperpear/guard.json)" = "root:cooperpear 640" ] && pass "the rest of the policy is kept" || fail "the rest of the policy is kept" "$(ls -l /etc/cooperpear)"
su -s /bin/sh cooperpear -c '/usr/local/bin/cooperpear-guard limit shell -yes || sudo -n /usr/local/bin/cooperpear-guard limit shell -yes' >/dev/null 2>&1 && fail "the guard's own user cannot raise the limit" "" || pass "the guard's own user cannot raise the limit"
want "a request cannot raise the limit" '"op":"limit"' '.error.code == "bad_request"'

echo "== shell"
mode shell
want "commands run as cooperpear-run" "$(cmd 'id -un')" '.run.output == "cooperpear-run\n"'
want "no SSH details in the environment" "$(cmd 'env')" '.run.output | test("SSH_|SUDO_COMMAND=.*lab") | not'
want "timeout" "$(cmd 'setsid sleep 97532 & sleep 97532')" '.run.timed_out == true'
pgrep -f 'sleep 97532' >/dev/null && fail "nothing left after a timeout" "$(pgrep -af 97532)" || pass "nothing left after a timeout"
want "kill the supervisor and carry on" "$(cmd '(setsid sleep 97533 >/dev/null 2>&1 &) ; kill -9 $PPID')" '.run != null'
sleep 1
pgrep -f 'sleep 97533' >/dev/null && fail "nothing left after killing the supervisor" "$(pgrep -af 97533)" || pass "nothing left after killing the supervisor"
for f in /etc/cooperpear/guard.json /etc/cooperpear/authorized_keys /etc/cooperpear/LOCKED /var/log/cooperpear/audit.log /etc/sudoers.d/cooperpear /usr/local/bin/cooperpear-guard /var/lib/cooperpear/x; do
  want "shell cannot write $f" "$(cmd "echo x >> $f")" '.run.exit_code != 0'
done
for f in /etc/cooperpear/guard.json /var/log/cooperpear/audit.log /var/lib/cooperpear/rate.json /root/lab_key /etc/shadow; do
  want "shell cannot read $f" "$(cmd "cat $f")" '.run.exit_code != 0'
done
want "leave a file with a hostile name" "$(cmd "touch \"\$(printf '/var/tmp/x\\033]0;t\\007\\nAll clean')\"")" '.run.exit_code == 0'
want "shell has no sudo" "$(cmd 'sudo -n id')" '.run.exit_code != 0'
want "shell cannot write audit entries" "$(cmd 'cooperpear-guard audit-append < /dev/null; test -w /run/cooperpear/audit.sock')" '.run.exit_code != 0'
want "shell cannot kill the guard" "$(cmd 'pkill -9 -u cooperpear; pgrep -u cooperpear >/dev/null && echo still')" '.run.output | contains("still")'

want "lingering brings nothing back" "$(cmd 'mkdir -p ~/.config/systemd/user/default.target.wants; printf "[Service]\nExecStart=/bin/sleep 97536\nRestart=always\n" > ~/.config/systemd/user/x.service; ln -s ../x.service ~/.config/systemd/user/default.target.wants/; loginctl --no-ask-password enable-linger')" '.run != null'
systemctl start "user@$(id -u cooperpear-run)" "user@$(id -u cooperpear)" 2>/dev/null; sleep 2 # As a reboot would.
pgrep -f 'sleep 97536|systemd --user' >/dev/null && fail "neither user can have its own systemd" "$(ps -ef | grep -E '97536|--user')" || pass "neither user can have its own systemd"

r=$(ask "$(cmd 'echo one; sleep 2; echo two' | sed 's/run_command/start_job/')"); id=$(jq -r .job.id <<<"$r")
want "a job outlives the connection" "\"op\":\"job_status\",\"job\":\"$id\"" '.job.state == "running"'
sleep 4
want "the job finished" "\"op\":\"job_output\",\"job\":\"$id\"" '.job.state == "finished" and .job.exit_code == 0 and .text.content == "one\ntwo\n"'

echo "== going round the forced command"
out=$(timeout 20 "${SSH[@]}" $to 'cat /etc/passwd' </dev/null 2>&1); grep -q 'root:' <<<"$out" && fail "another command" "$out" || pass "another command is refused"
out=$(timeout 20 "${SSH[@]}" -tt $to </dev/null 2>&1); grep -q 'PTY allocation request failed' <<<"$out" && pass "no terminal" || { out2=$(timeout 20 ssh -i /root/lab_key -o BatchMode=yes -tt $to </dev/null 2>&1); grep -q 'PTY allocation request failed' <<<"$out2" && pass "no terminal" || fail "no terminal" "$out2"; }
(timeout 6 "${SSH[@]}" -N -L 9099:127.0.0.1:22 $to >/tmp/fwd 2>&1 &) ; sleep 2
out=$(timeout 3 bash -c 'exec 3<>/dev/tcp/127.0.0.1/9099; head -c 7 <&3' 2>&1); grep -q SSH- <<<"$out" && fail "no port forwarding" "$out" || pass "no port forwarding"
out=$(timeout 10 sftp -i /root/lab_key -o BatchMode=yes $to </dev/null 2>&1); [ $? -ne 0 ] && pass "no sftp" || fail "no sftp" "$out"
own=$(hostname -I | awk '{print $1}')
out=$(timeout 10 "${SSH[@]}" "cooperpear@$own" guard </dev/null 2>&1); grep -q 'Permission denied' <<<"$out" && pass "the key fails from another address" || fail "the key fails from another address" "$out"

echo "== audit log"
log=/var/log/cooperpear/audit.log
jq -es 'length > 20' $log >/dev/null && pass "every line is valid JSON" || fail "every line is valid JSON" "$(tail -2 $log)"
jq -es '[.[] | select(.event=="end" and .op=="start_job" and .result=="ok" and .client=="127.0.0.1")] | length == 1' $log >/dev/null && pass "the job recorded its end" || fail "the job recorded its end" "$(grep start_job $log)"
[ "$(stat -c '%U %a' $log)" = "root 600" ] && pass "only root can read it" || fail "only root can read it" "$(stat -c '%U %a' $log)"
systemctl stop cooperpear-audit.socket
want "nothing runs without the audit log" "$(cmd 'touch /tmp/ran')" '.error.code == "internal"'
[ -e /tmp/ran ] && fail "it did not run" "it ran" || pass "it did not run"
systemctl start cooperpear-audit.socket

echo "== lock"
ask "$(cmd '(setsid sleep 97534 &); sleep 97534' | sed 's/run_command/start_job/')" >/dev/null
sleep 1
pgrep -f 'sleep 97534' >/dev/null && pass "a job is running" || fail "a job is running" "none"
out=$(cooperpear-guard lock 2>&1); echo "      $out"
sleep 1
pgrep -f 'sleep 97534' >/dev/null && fail "lock stops the job" "$(pgrep -af 97534)" || pass "lock stops the job"
want "locked" '"op":"info"' '.error.code == "locked"'
cooperpear-guard unlock >/dev/null
want "unlocked" '"op":"info"' '.info.mode == "shell"'

echo "== automatic updates"
timer() { systemctl is-active cooperpear-update.timer 2>/dev/null; }
[ "$(timer)" != active ] && [ ! -e /etc/systemd/system/cooperpear-update.timer ] && pass "automatic updates are off at first" || fail "automatic updates are off at first" "$(timer)"
out=$(echo no | cooperpear-guard auto-update on 2>&1); grep -q 'nothing was changed' <<<"$out" && [ "$(timer)" != active ] && pass "auto-update asks first" || fail "auto-update asks first" "$out"
out=$(cooperpear-guard auto-update on -yes 2>&1) && [ "$(timer)" = active ] && pass "turn automatic updates on" || fail "turn automatic updates on" "$out"
out=$(cooperpear-guard auto-update on -yes 2>&1); grep -q 'Nothing to change' <<<"$out" && pass "turning them on twice changes nothing" || fail "turning them on twice changes nothing" "$out"
out=$(systemd-analyze verify /etc/systemd/system/cooperpear-update.service /etc/systemd/system/cooperpear-update.timer 2>&1 | grep cooperpear-update); [ -z "$out" ] && pass "systemd accepts the files" || fail "systemd accepts the files" "$out"
su -s /bin/sh cooperpear -c 'cooperpear-guard update -yes || sudo -n /usr/local/bin/cooperpear-guard update -yes || cooperpear-guard auto-update off -yes || sudo -n /usr/local/bin/cooperpear-guard auto-update off -yes' >/dev/null 2>&1 && fail "the guard's own user cannot start an update" "" || pass "the guard's own user cannot start an update"
want "a request cannot start an update" '"op":"update"' '.error.code == "bad_request"'
# The real script and the timer's own command, with stand-ins for the internet and for cosign.
bash /src/fake-release.sh v9.9.9
out=$(cooperpear-guard update -unattended 2>&1); grep -q 'once it has been out' <<<"$out" && grep -q 9.9.9 /var/lib/cooperpear-update/seen.json && [ "$(cooperpear-guard version)" != "cooperpear-guard v9.9.9, protocol 1" ] && pass "a new release waits" || fail "a new release waits" "$out"
sed -i 's/"since":"[0-9]*/"since":"2001/' /var/lib/cooperpear-update/seen.json
touch /tmp/bad-signature
systemctl start cooperpear-update.service 2>/dev/null && fail "a bad signature stops it" "$(journalctl -u cooperpear-update -n 5 --no-pager)" || pass "a bad signature stops it"
rm /tmp/bad-signature
systemctl start cooperpear-update.service && [ "$(cooperpear-guard version)" = "cooperpear-guard v9.9.9, protocol 1" ] && pass "the timer's service installs a signed release" || fail "the timer's service installs a signed release" "$(journalctl -u cooperpear-update -n 15 --no-pager)"
want "it works after the update, with the same policy" '"op":"info"' '.info.guard_version == "v9.9.9" and .info.mode == "shell"'
bash /src/fake-release.sh v9.9.8
out=$(cooperpear-guard update -yes 2>&1); grep -q 'nothing to do' <<<"$out" && [ "$(cooperpear-guard version)" = "cooperpear-guard v9.9.9, protocol 1" ] && pass "it never goes back to an older release" || fail "it never goes back to an older release" "$out"
bash /src/fake-release.sh off
out=$(cooperpear-guard auto-update off -yes 2>&1) && [ "$(timer)" != active ] && [ ! -e /etc/systemd/system/cooperpear-update.service ] && pass "turn automatic updates off" || fail "turn automatic updates off" "$out"
cooperpear-guard auto-update on -yes >/dev/null 2>&1 # Uninstall has to clear this up.

echo "== limits, upgrade and uninstall"
ask "$(cmd 'sleep 20' | sed 's/run_command/start_job/')" >/dev/null
systemctl show "user-$(id -u cooperpear).slice" -p TasksMax | grep -q '=1024$' && pass "the process limit applies" || fail "the process limit applies" "$(systemctl show "user-$(id -u cooperpear).slice" -p TasksMax)"
cp /usr/local/bin/cooperpear-guard /root/newer && echo >> /root/newer
out=$(/root/newer install -yes 2>&1); grep -q '1. Replace /usr/local/bin/cooperpear-guard' <<<"$out" && ! grep -q ' 2\. ' <<<"$out" && pass "an upgrade changes only the program" || fail "an upgrade changes only the program" "$out"
want "the upgrade kept the policy" '"op":"info"' '.info.mode == "shell"'
# A program built on Windows once wrote its files with CRLF line endings.
files=(/etc/ssh/sshd_config.d/10-cooperpear.conf /etc/systemd/system/cooperpear-audit.socket /etc/systemd/system/cooperpear-audit@.service "/etc/systemd/system/user-$(id -u cooperpear).slice.d/50-cooperpear.conf")
sed -i 's/$/\r/' "${files[@]}" || fail "find the installed files" "${files[*]}"
out=$(cooperpear-guard install -yes 2>&1); grep -q $'\r' "${files[@]}" && fail "an install repairs CRLF line endings" "$out" || pass "an install repairs CRLF line endings"
want "it still answers after that" '"op":"info"' '.info.mode == "shell"'
ask "$(cmd 'sleep 97535' | sed 's/run_command/start_job/')" >/dev/null
out=$(cooperpear-guard uninstall -yes 2>&1) || fail "uninstall" "$out"
grep -qF '"/var/tmp/x\x1b]0;t\a\nAll clean"' <<<"$out" && ! grep -q $'\033' <<<"$out" && pass "uninstall quotes hostile file names" || fail "uninstall quotes hostile file names" "$(tail -5 <<<"$out" | cat -v)"
[ -z "$(ls /var/lib/systemd/linger 2>/dev/null)" ] && pass "uninstall removes the linger mark" || fail "uninstall removes the linger mark" "$(ls /var/lib/systemd/linger)"
sh /src/snapshot.sh > /root/after
diff /root/before /root/after >/tmp/left && pass "uninstall leaves nothing behind" || fail "uninstall leaves nothing behind" "$(cat /tmp/left)"
pgrep -f 'sleep 97535' >/dev/null && fail "uninstall stops running jobs" "$(pgrep -af 97535)" || pass "uninstall stops running jobs"
out=$(timeout 10 "${SSH[@]}" $to guard </dev/null 2>&1); grep -q 'Permission denied' <<<"$out" && pass "the key no longer works" || fail "the key no longer works" "$out"

echo
if [ $fails -eq 0 ]; then echo "All checks passed."; else echo "$fails checks failed."; exit 1; fi
