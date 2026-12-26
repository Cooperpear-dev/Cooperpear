#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Runs every fuzz test in the repository, all at the same time.
# Usage: scans/fuzz.sh [SECONDS-EACH] [CHECKOUT]
set -uo pipefail
seconds=${1:-60}
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
cd "${2:-$(dirname "$0")/..}" || exit 2
mapfile -t tests < <(grep -rhoHE '^func Fuzz[A-Za-z0-9_]+' --include='*_test.go' internal cmd | sed 's/func //')
[ ${#tests[@]} -gt 0 ] || { echo "No fuzz tests found."; exit 1; }
workers=$(($(nproc) / ${#tests[@]}))
[ $workers -gt 0 ] || workers=1
declare -A pid
for t in "${tests[@]}"; do
  name=${t#*:}
  go test "./$(dirname "${t%%:*}")" -run '^$' -fuzz "^$name\$" -fuzztime "${seconds}s" -parallel $workers >"$out/$name" 2>&1 &
  pid[$name]=$!
done
status=0
for name in "${!pid[@]}"; do
  if wait "${pid[$name]}"; then
    echo "clean     $name, $(grep -o 'execs: [0-9]*' "$out/$name" | tail -1)"
  else
    echo "FAILED    $name"
    cat "$out/$name"
    status=1
  fi
done
exit $status
