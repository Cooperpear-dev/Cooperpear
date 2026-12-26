#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Runs the tests on this computer and prints a table to paste into the pull
# request. Nothing runs on GitHub. Use a throwaway computer, as root, with Go
# and Docker, because the shell mode tests end other programs.
# Usage: scripts/test.sh quick|full
#   quick: unit tests, scans and the public copy
#   full:  also real SSH, attacks, older versions, fuzzing and the release build
set -uo pipefail
cd "$(dirname "$0")/.." || exit
case "${1:-}" in quick | full) ;; *) echo "Usage: scripts/test.sh quick|full" >&2; exit 2 ;; esac
[ "$(id -u)" = 0 ] || { echo "Run this as root, on a throwaway computer." >&2; exit 2; }
logs=$(mktemp -d)
failed=0
rows=
step() {
  local name=$1 log=$logs/${1//[^a-zA-Z0-9]/-}.log start=$SECONDS result=passed
  shift
  echo "... $name"
  if ! "$@" >"$log" 2>&1; then
    result=**FAILED**
    failed=1
    # The attack suite says so when some attacks could not run here.
    if grep -q '^INCOMPLETE' "$log"; then result="**INCOMPLETE**: $(grep -E '^[0-9]+ held' "$log")"; fi
    tail -n 30 "$log"
  fi
  rows+="| $name | $result | $((SECONDS - start)) s |"$'\n'
}
formatted() { local bad; bad=$(gofmt -l .); echo "$bad"; [ -z "$bad" ]; }
vet() { go vet ./... && (cd attacks && go vet ./...); }
hosted() { cd hosted && go vet ./... && go test -race ./...; }
attack() { lab/lab.sh up && (cd attacks && go run ./cmd/attack -slow); local s=$?; lab/lab.sh down >/dev/null 2>&1; return $s; }
ssh_test() { TEST=$1 test/guard-ssh/run.sh "$2"; }

step "Formatting" formatted
step "go vet" vet
step "Unit tests" go test -race ./...
[ ! -d hosted ] || step "Hosted version" eval '(hosted)'
step "Public copy" scripts/launch-check.sh --early
step "Scans" scans/scan.sh
if [ "$1" = full ]; then
  for base in debian:13 ubuntu:24.04 ubuntu:26.04; do
    for part in guard gateway; do step "Real SSH, $part on $base" ssh_test $part $base; done
  done
  step "Release build and install.sh" test/release/run.sh
  step "Fuzz tests" scans/fuzz.sh 60
  step "Older versions" test/compat/run.sh
  step "Attack suite" attack
fi
echo
echo "\`scripts/test.sh $1\` at $(git rev-parse --short HEAD)$([ -z "$(git status --porcelain)" ] || echo ', with changes that are not committed'):"
printf '\n| Test | Result | Time |\n| --- | --- | --- |\n%s' "$rows"
echo
echo "Logs are in $logs."
exit $failed
