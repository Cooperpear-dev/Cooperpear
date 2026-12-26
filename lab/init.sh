#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Starts systemd in a container. Current systemd needs cgroup v2. On a host that
# still uses v1, this gives the container its own v2 tree first.
set -eu
if [ "$(stat -fc %T /sys/fs/cgroup)" != cgroup2fs ]; then
  umount -R /sys/fs/cgroup 2>/dev/null || umount -l /sys/fs/cgroup
  mount -t cgroup2 cgroup2 /sys/fs/cgroup
  own="/sys/fs/cgroup/cooperpear-lab-$(hostname)-$(cat /proc/sys/kernel/random/uuid)"
  mkdir -p "$own"
  echo $$ > "$own/cgroup.procs"
  exec unshare -C sh -c 'umount /sys/fs/cgroup; mount -t cgroup2 cgroup2 /sys/fs/cgroup; exec /sbin/init'
fi
exec /sbin/init
