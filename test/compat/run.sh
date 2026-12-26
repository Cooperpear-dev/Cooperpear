#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Runs this gateway with each older guard in supported.txt, upgrades one guard
# in place, then runs the older gateway with both. Needs Docker, and the full
# git history. It replaces the lab. Usage: test/compat/run.sh [NAME...]
set -euo pipefail
cd "$(dirname "$0")/../.."
work=$(mktemp -d)
trap 'rm -rf "$work"; lab/lab.sh down >/dev/null 2>&1 || true' EXIT
status=0 tested=0 skipped=0
public=https://github.com/Cooperpear-dev/cooperpear
if [ "$(git rev-parse --is-shallow-repository)" = true ]; then
  echo "This needs the full git history. Run git fetch --unshallow first." >&2
  exit 1
fi
have() { git cat-file -e "$1^{commit}" 2>/dev/null; }
check() {
  echo "--- $1"
  (cd attacks && COMPAT_OLD=$2 go run ./cmd/attack -compat -json "$work/results.json") || status=1
}
in_gateway() { docker exec cooperpear-lab-gateway-1 "$@"; }
while read -r ref name; do
  case "$ref" in '' | '#'*) continue ;; esac
  [ $# = 0 ] || [[ " $* " == *" $name "* ]] || continue
  echo "=== $name"
  if ! have "$ref"; then
    case "$ref" in
      v*)
        # The releases live in the public repo. A tag nobody has is a failure.
        GIT_TERMINAL_PROMPT=0 git fetch -q --no-tags "$public" "refs/tags/$ref:refs/tags/$ref" || true
        if ! have "$ref"; then
          echo "FAILED: the tag $ref is not here or in the public repo."
          status=1
          continue
        fi
        ;;
      *)
        # A commit from before the public repo's own history starts.
        echo "SKIPPED: the commit $ref is not in this repo's history. $name was NOT tested."
        skipped=$((skipped + 1))
        continue
        ;;
    esac
  fi
  tested=$((tested + 1))
  mkdir -p "$work/$name/src"
  git archive "$ref" | tar -x -C "$work/$name/src"
  flags=
  case "$ref" in v*) flags="-X main.version=$ref -X cooperpear/internal/guard.Version=$ref" ;; esac
  (cd "$work/$name/src" && CGO_ENABLED=0 go build -trimpath -ldflags "$flags" -o "$work/$name/" ./cmd/...)
  CGO_ENABLED=0 go build -trimpath -o "$work/$name/new-guard" ./cmd/cooperpear-guard

  COOPERPEAR_GUARD=$work/$name/cooperpear-guard lab/lab.sh up >/dev/null
  check "this gateway, two guards from $name" target-a,target-b
  docker cp -q "$work/$name/new-guard" cooperpear-lab-target-a-1:/root/new-guard
  docker exec cooperpear-lab-target-a-1 /root/new-guard install -yes >/dev/null
  check "the same, with the guard on target-a upgraded in place" target-b
  docker cp -q "$work/$name/cooperpear-gateway" cooperpear-lab-gateway-1:/root/old-gateway
  in_gateway /root/old-gateway install -yes >/dev/null
  in_gateway systemctl restart cooperpear-gateway
  check "the gateway from $name, with one new guard and one of its own age" ""
done < test/compat/supported.txt
echo "Versions tested: $tested. Skipped: $skipped."
if [ $status != 0 ]; then
  echo "Something failed."
elif [ $tested = 0 ]; then
  echo "No older version was tested."
else
  echo "Every version tested works with this one."
fi
exit $status
