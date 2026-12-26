#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Tells CI whether the slow jobs are needed: prints code=true or code=false.
# Usage: scripts/code-changed.sh EVENT [BASE-COMMIT]
set -euo pipefail
case "$1" in
  schedule) echo code=false; exit ;; # The weekly run is for the scans.
  pull_request) ;;
  *) echo code=true; exit ;; # Started by hand, or by a release.
esac
files=$(git diff --name-only --no-renames "$2...HEAD")
echo "$files" >&2
# Anything not known to be harmless counts as code.
if [ -n "$files" ] && ! grep -qvE '^(docs|site|brand)/|\.md$|^\.github/ISSUE_TEMPLATE/|^\.github/workflows/site\.yml$' <<<"$files"; then
  echo code=false
else
  echo code=true
fi
