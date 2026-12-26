#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Runs inside the throwaway container. Sets up a demo service, then installs
# the guard with its own installer.
set -eu
install -d -m 0755 /srv/app
echo 'hello from the app' > /srv/app/app.log
echo 'DB_PASSWORD=example' > /srv/app/.env
cat > /etc/systemd/system/demo.service <<'U'
[Service]
ExecStart=/bin/sh -c 'echo demo started; exec sleep infinity'
U
cat > /srv/slow-root <<'U'
#!/bin/sh
sleep 97531
U
chmod 0755 /srv/slow-root
systemctl daemon-reload
systemctl start demo.service
ssh-keygen -q -t ed25519 -N '' -f /root/lab_key
: > /etc/crontab

sh /src/snapshot.sh > /root/before
/src/cooperpear-guard install -yes -from "${GATEWAY_IP:-127.0.0.1}" -key "$(cat /root/lab_key.pub)"
