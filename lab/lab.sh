#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# The disposable test lab: one gateway, two targets, one intruder and a
# stand-in for Cloudflare Access. Needs Docker with compose, and Go.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
root=$(dirname "$here")
state=$here/.state
# Where the guard and gateway are built from. Set it to test another checkout.
src=${COOPERPEAR_SRC:-$root}
# Set this to a guard program to install that one on the targets instead.
guard=${COOPERPEAR_GUARD:-}
dc() { docker compose -f "$here/compose.yml" "$@"; }

usage() {
  cat <<'U'
Usage: lab/lab.sh COMMAND

  up              build and start a fresh lab
  down            remove the lab and everything in it
  mode T MODE     set a target's policy mode, for example: mode target-a shell
  sh MACHINE      open a root shell on a lab machine
  status          show what is running
U
}

build() {
  export CGO_ENABLED=0
  rm -rf "$state/share"
  mkdir -p "$state/share"
  (cd "$src" && go build -trimpath -o "$state/share/" ./cmd/...)
  [ -z "$guard" ] || cp "$guard" "$state/share/cooperpear-guard"
  (cd "$root/attacks" && go build -trimpath -o "$state/share/" ./cmd/pipe ./cmd/access)
  cp "$here"/{policy.json,gateway.json,setup-target.sh,setup-gateway.sh,lab-mode} "$state/share/"
  rm -rf "$state/access"
  mkdir -p "$state/access"
  "$state/share/access" gen "$state/access"
  mv "$state"/access/ssh_key "$state/ssh_key"
  mv "$state"/access/ssh_key.pub "$state/share/"
}

wait_ready() {
  for _ in $(seq 60); do
    # The exit code is no use: "degraded" is fine here, as SSH has no keys yet.
    case "$(docker exec "cooperpear-lab-$1-1" systemctl is-system-running 2>/dev/null || true)" in
      running | degraded) return ;;
    esac
    sleep 0.5
  done
  echo "$1 did not start" >&2
  docker logs "cooperpear-lab-$1-1" 2>&1 | tail -20 >&2
  return 1
}

up() {
  dc down -v --remove-orphans >/dev/null 2>&1 || true
  build
  dc build -q
  dc up -d --quiet-pull 2>/dev/null || dc up -d
  for m in gateway target-a target-b intruder access spare-a spare-b; do
    wait_ready "$m"
    docker cp -q "$state/share/." "cooperpear-lab-$m-1:/lab"
  done
  # The signing key goes to the access machine only, never to the gateway.
  docker cp -q "$state/access/." cooperpear-lab-access-1:/access
  docker exec cooperpear-lab-access-1 systemd-run -q --unit=lab-access /lab/access serve /access
  docker exec cooperpear-lab-access-1 systemd-run -q --unit=lab-dns /lab/access dns /access/rebind
  docker cp -q "$state/access/ca.crt" cooperpear-lab-gateway-1:/usr/local/share/ca-certificates/cooperpear-lab.crt
  docker exec cooperpear-lab-gateway-1 update-ca-certificates >/dev/null 2>&1
  for m in target-a target-b; do docker exec "cooperpear-lab-$m-1" sh /lab/setup-target.sh; done
  if [ -e "$state/share/cooperpear-gateway" ]; then
    # An administrator would read each fingerprint on the target itself.
    for m in target-a target-b; do
      docker exec "cooperpear-lab-$m-1" sh -c 'ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | cut -d" " -f2' |
        docker exec -i cooperpear-lab-gateway-1 sh -c "cat > /lab/fingerprint-$m"
    done
    docker exec cooperpear-lab-gateway-1 mkdir -p /lab/gateway-key
    docker cp -q "$state/ssh_key" cooperpear-lab-gateway-1:/lab/gateway-key/ssh_key
    docker exec cooperpear-lab-gateway-1 sh /lab/setup-gateway.sh
  else
    echo "There is no gateway in this checkout, so the gateway machine is empty."
  fi
  for m in spare-a spare-b; do
    docker exec "cooperpear-lab-$m-1" sh -c 'ssh-keygen -A >/dev/null; systemctl reset-failed ssh 2>/dev/null || true; systemctl restart ssh; systemctl start cron atd'
  done
  # An SSH server with ordinary settings. The attacks run against it first, to
  # prove they work when nothing stops them.
  docker exec cooperpear-lab-intruder-1 sh -c 'install -d -m 0700 /root/.ssh && install -m 0600 /lab/ssh_key.pub /root/.ssh/authorized_keys &&
    ssh-keygen -A >/dev/null && { systemctl reset-failed ssh 2>/dev/null || true; } && systemctl restart ssh'
  echo "The lab is up. Run the attacks with: (cd attacks && go run ./cmd/attack)"
}

case "${1:-}" in
  up) up ;;
  down) dc down -v --remove-orphans; rm -rf "$state" ;;
  mode) docker exec "cooperpear-lab-$2-1" lab-mode "$3" ;;
  sh) docker exec -it "cooperpear-lab-$2-1" bash ;;
  status) dc ps ;;
  *) usage; exit 2 ;;
esac
