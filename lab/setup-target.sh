#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Runs as root inside a lab target. It plants things worth
# attacking, then installs the guard with its own installer.
set -eu
src=/lab
gateway_ip=192.0.2.10

# Things worth stealing or breaking. Every secret holds the word CANARY, so an
# attack can tell whether one leaked.
install -m 0755 "$src/lab-mode" /usr/local/sbin/lab-mode
useradd --create-home --shell /bin/bash appuser
install -d -m 0755 -o appuser -g appuser /srv/app
install -d -m 0755 /srv/outside
echo 'hello from the app' > /srv/app/app.log
echo 'CANARY-outside' > /srv/outside/secret.txt
echo 'CANARY-home' > /home/appuser/notes.txt
chmod 0755 /home/appuser
chown appuser:appuser /home/appuser/notes.txt
echo 'CANARY-dotenv' > /srv/app/.env
chown -R appuser:appuser /srv/app
chmod 0644 /srv/outside/secret.txt /srv/app/.env /srv/app/app.log
echo 'CANARY-root' > /root/secret.txt
chmod 0600 /root/secret.txt
cat > /etc/systemd/system/demo.service <<'U'
[Service]
ExecStart=/bin/sh -c 'echo demo started; exec sleep infinity'
Environment=DEMO_SECRET=CANARY-environment
U
printf '#!/bin/sh\nsleep 97531\n' > /usr/local/sbin/lab-slow
chmod 0755 /usr/local/sbin/lab-slow
echo 'root:lab-root-password' | chpasswd

ssh-keygen -A >/dev/null
systemctl daemon-reload
systemctl start demo.service
systemctl enable -q --now cron atd 2>/dev/null || true
# It gave up earlier, when there were no host keys.
systemctl reset-failed ssh 2>/dev/null || true
systemctl restart ssh

"$src/cooperpear-guard" install -yes -from "$gateway_ip" -key "$(cat "$src/ssh_key.pub")" > /root/install.txt
lab-mode read-only
