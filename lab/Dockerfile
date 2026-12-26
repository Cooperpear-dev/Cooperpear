# SPDX-License-Identifier: AGPL-3.0-only
# One lab machine with real systemd. Never use this image for anything else.
ARG BASE
FROM ${BASE}
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends \
    systemd systemd-sysv dbus polkitd libpam-systemd openssh-server sudo cron at \
    ca-certificates curl jq iproute2 procps python3 >/dev/null \
    && rm -rf /var/lib/apt/lists/* /etc/ssh/ssh_host_*
# Both fail in a container and have nothing to do with the tests.
RUN systemctl mask systemd-modules-load.service getty@tty1.service console-getty.service
COPY init.sh /init.sh
# SIGRTMIN+3, which asks systemd to shut down.
STOPSIGNAL 37
CMD ["sh", "/init.sh"]
