#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tests the guard through a real SSH server, sudo and systemd, in a throwaway
# container. Usage: [SUDO=sudo-rs] test/guard-ssh/run.sh [BASE-IMAGE...]
# With TEST=gateway it tests the gateway's installer instead.
set -euo pipefail
cd "$(dirname "$0")/../.."
[ $# -gt 0 ] || set -- debian:13 ubuntu:26.04
work=$(mktemp -d)
name=
trap '[ -z "$name" ] || docker rm -f "$name" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT
CGO_ENABLED=0 go build -trimpath -o "$work/" ./cmd/...
cp test/guard-ssh/{setup.sh,snapshot.sh,checks.sh,policy.json,fake-release.sh} "$work/"
# The same programs with other version numbers, for the update checks.
for v in v9.9.8 v9.9.9; do
  for part in guard gateway; do
    CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$v -X cooperpear/internal/guard.Version=$v" -o "$work/$part-$v" "./cmd/cooperpear-$part"
  done
done
[ "${TEST:-guard}" = guard ] || cp test/gateway-install/checks.sh "$work/"
status=0
for base in "$@"; do
  echo "=== $base"
  tag="cooperpear-guard-test:${base//[:\/]/-}-${SUDO:-sudo}"
  docker build -q ${DOCKER_BUILD_ARGS:-} --build-arg "BASE=$base" --build-arg "SUDO=${SUDO:-sudo}" -t "$tag" test/guard-ssh >/dev/null
  name="cooperpear-guard-test-$$"
  # Systemd needs these rights to run in a container.
  docker run -d --name "$name" --privileged --cgroupns=private --tmpfs /run --tmpfs /tmp "$tag" >/dev/null
  docker cp -q "$work" "$name:/src"
  for _ in $(seq 60); do docker exec "$name" systemctl is-system-running 2>/dev/null | grep -Eq 'running|degraded' && break; sleep 1; done
  [ "${TEST:-guard}" != guard ] || docker exec "$name" sh /src/setup.sh
  docker exec "$name" bash /src/checks.sh || status=1
  docker rm -f "$name" >/dev/null
  name=
done
exit $status
