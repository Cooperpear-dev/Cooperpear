# SPDX-License-Identifier: AGPL-3.0-only
# A throwaway target server. Never use this image for anything else.
ARG BASE
FROM ${BASE}
ARG SUDO=sudo
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    systemd systemd-sysv dbus openssh-server openssh-client "$SUDO" jq libpam-systemd procps cron logrotate iproute2 && rm -rf /var/lib/apt/lists/*
STOPSIGNAL SIGRTMIN+3
COPY init.sh /init.sh
CMD ["sh", "/init.sh"]
