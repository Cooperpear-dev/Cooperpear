#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Runs as root inside the lab gateway. It uses the real installer.
set -eu
src=/lab
etc=/etc/cooperpear-gateway

# The gateway has an SSH server too, as a real one would. It must never be able
# to reach it as a target.
ssh-keygen -A >/dev/null
sed -i 's/^#*LogLevel.*/LogLevel VERBOSE/' /etc/ssh/sshd_config
systemctl reset-failed ssh 2>/dev/null || true
systemctl restart ssh

"$src/cooperpear-gateway" install -yes -host mcp.example.com -team lab-team.cloudflareaccess.com \
  -audience "$(printf 'a%.0s' $(seq 64))" -emails will@example.com >/dev/null
# The attacks need to know the key, and need higher limits. cat keeps the
# owner and mode the installer chose.
cat "$src/gateway-key/ssh_key" > "$etc/ssh_key"
rm -rf "$src/gateway-key"
cat "$src/gateway.json" > "$etc/config.json"

for t in target-a:192.0.2.21 target-b:192.0.2.22; do
  cooperpear-gateway server add -fingerprint "$(cat "$src/fingerprint-${t%%:*}")" "${t%%:*}" "${t##*:}"
done
cooperpear-gateway check
cooperpear-gateway unlock
systemctl restart cooperpear-gateway
