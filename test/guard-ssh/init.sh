#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# New systemd versions need cgroup v2. On a host still using v1, give the
# container its own v2 tree first.
set -e
if [ "$(stat -fc %T /sys/fs/cgroup)" != cgroup2fs ]; then
  umount -R /sys/fs/cgroup
  mount -t cgroup2 cgroup2 /sys/fs/cgroup
  mkdir -p "/sys/fs/cgroup/lab-$(hostname)"
  echo $$ > "/sys/fs/cgroup/lab-$(hostname)/cgroup.procs"
  exec unshare -C sh -c 'umount /sys/fs/cgroup; mount -t cgroup2 cgroup2 /sys/fs/cgroup; exec /sbin/init'
fi
exec /sbin/init
