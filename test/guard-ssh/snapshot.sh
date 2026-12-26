#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Lists every file an installer could leave behind, with owner, mode and
# contents. Files ending in - are backups that useradd makes.
find /etc /usr/local /var/lib /var/log /var/spool -xdev \
  -not -name '*-' -not -path '/var/log/journal*' -not -path '/var/lib/systemd/*' \
  -not -path '/var/log/*tmp*' -not -name lastlog -not -name faillog -not -path '/var/lib/sudo*' \
  -not -path '/etc/.pwd.lock' -not -path '/var/lib/logrotate/status' -printf '%p %u:%g %m %l\n' | sort
sha256sum /etc/passwd /etc/group /etc/shadow /etc/gshadow /etc/ssh/sshd_config
