#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tells CI which jobs are needed. It prints two lines:
#   code=true if the unit tests and scans should run
#   slow=true if the slow jobs should run too
# Usage: PRIVATE=true|false scripts/code-changed.sh EVENT [BASE-COMMIT]
# A private repository pays for its minutes, so there the slow jobs run only
# when a person starts them, or for a release.
set -euo pipefail
case "$1" in
  schedule) printf 'code=true\nslow=false\n'; exit ;; # The weekly run is for the scans.
  pull_request) ;;
  *) printf 'code=true\nslow=true\n'; exit ;; # Started by hand, or by a release.
esac
files=$(git diff --name-only --no-renames "$2...HEAD")
echo "$files" >&2
code=true
# Anything not known to be harmless counts as code.
if [ -n "$files" ] && ! grep -qvE '^(docs|site|brand)/|\.md$|^\.github/ISSUE_TEMPLATE/|^\.github/workflows/site\.yml$' <<<"$files"; then
  code=false
fi
slow=$code
[ "${PRIVATE:-}" != true ] || slow=false
printf 'code=%s\nslow=%s\n' "$code" "$slow"
