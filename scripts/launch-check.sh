#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Checks the public copy of the last commit: no gaps marked LAUNCH, no links to
# files that are not there, no private details, and one address for the project.
# A release can't be built until it passes. With --early it leaves out the gaps.
set -euo pipefail
cd "$(dirname "$0")/.."
words=$PWD/scripts/private-words.txt
notes=$PWD/docs/LAUNCH.md
copy=$(mktemp -d)
trap 'rm -rf "$copy"' EXIT
git archive HEAD | tar -x -C "$copy"
cd "$copy"
status=0
if [ "${1:-}" != --early ]; then
  # Split, so that this line does not find itself.
  if grep -rn --exclude-dir=node_modules "LAUNCH"":" .; then
    echo "Fill in the gaps above first."
    status=1
  fi
fi
look() { grep -rnIE --exclude-dir=node_modules --exclude-dir=.git "$@" .; }
repo=$(sed -n 's/^repo=//p' install.sh)
owner=${repo%/*}
# The list of private words is not in the public copy, so only the private
# repository makes this check.
private=
if [ -s "$words" ]; then
  private=$(look -f <(grep -v '^#' "$words") | grep -v "$repo" || true)
elif [ -e "$notes" ]; then
  echo "scripts/private-words.txt is missing, so private details were not checked."
  status=1
fi
if [ -n "$private" ]; then
  echo "$private"
  echo "The lines above hold private details, or name a person."
  status=1
fi
if look -o 'github(usercontent)?\.com/[A-Za-z0-9-]+/cooperpear\b' | grep -v "/$owner/cooperpear$"; then
  echo "The lines above do not use the address in install.sh, $repo."
  status=1
fi
grep -q "github.repository == '$repo'" .github/workflows/release.yml || { echo "release.yml does not name $repo, so it would never run"; status=1; }
while IFS= read -r line; do
  file=${line%%:*}
  link=${line#*](}
  link=${link%)}
  link=${link%%#*}
  # A leading slash is an address on the site, and the site's own tests check those.
  case "$link" in '' | /* | *://* | mailto:*) continue ;; esac
  [ -e "$(dirname "$file")/$link" ] || { echo "$file links to $link, which is not in the public copy"; status=1; }
done < <(grep -roE --include='*.md' '\]\([^)]+\)' .)
exit $status
