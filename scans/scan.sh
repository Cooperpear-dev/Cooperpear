#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Runs every scanner and shows what is not explained in accepted.json. A
# scanner that can't run counts as a failure, never as a pass. Reports go to scans/out.
# Usage: scans/scan.sh [CHECKOUT], this repository if not given.
set -uo pipefail
here=$(cd "$(dirname "$0")" && pwd)
top=$(cd "${1:-$here/..}" && pwd)
tools=$here/.tools
out=$here/out
mkdir -p "$tools/bin" "$out"
command -v docker >/dev/null || { echo "This needs Docker."; exit 2; }

# Pinned, so a bad release cannot slip in.
gosec=v2.31.0
govulncheck=v1.11.0
gitleaks=v8.30.1
semgrep=1.190.0
trivy=ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36

get() { [ -x "$tools/bin/$1" ] || GOBIN="$tools/bin" go install "$2"; }
get gosec "github.com/securego/gosec/v2/cmd/gosec@$gosec"
get govulncheck "golang.org/x/vuln/cmd/govulncheck@$govulncheck"
get gitleaks "github.com/zricethezav/gitleaks/v8@$gitleaks"
[ -x "$tools/semgrep/bin/semgrep" ] || { python3 -m venv "$tools/semgrep" && "$tools/semgrep/bin/pip" install -q "semgrep==$semgrep"; }

# Each scan runs at the same time as the others and leaves its exit code behind.
scan() {
  local name=$1
  shift
  ( "$@" > "$out/$name.txt" 2>&1; echo $? > "$out/$name.exit" ) &
}
in_dir() { cd "$1" && shift && "$@"; }

rm -f "$out"/*
scan gosec in_dir "$top" "$tools/bin/gosec" -quiet -no-fail -exclude-dir=attacks -exclude-dir=hosted -fmt json -out "$out/gosec.json" ./...
scan govulncheck in_dir "$top" "$tools/bin/govulncheck" ./...
# The hosted version is its own module, and is not in the public copy.
if [ -d "$top/hosted" ]; then
  scan gosec-hosted in_dir "$top/hosted" "$tools/bin/gosec" -quiet -no-fail -fmt json -out "$out/gosec-hosted.json" ./...
  scan govulncheck-hosted in_dir "$top/hosted" "$tools/bin/govulncheck" ./...
fi
if [ -d "$top/attacks" ]; then
  scan govulncheck-attacks in_dir "$top/attacks" "$tools/bin/govulncheck" ./...
fi
scan gitleaks in_dir "$top" "$tools/bin/gitleaks" git --no-banner --redact --config "$here/gitleaks.toml" .
# The default time limit for each rule is too short for a small computer.
scan semgrep in_dir "$top" "$tools/semgrep/bin/semgrep" scan --metrics=off --timeout 120 --quiet --json --output "$out/semgrep.json" \
  --config p/golang --config p/security-audit --config p/secrets --config p/dockerfile --config p/github-actions \
  --exclude node_modules --exclude .tools --exclude .state .
ca=${SSL_CERT_FILE:-}
scan trivy docker run --rm --network host -v "$top:/src:ro" -v "$out:/out" -v cooperpear-trivy:/root/.cache/trivy \
  -e HTTPS_PROXY="${HTTPS_PROXY:-}" -e NO_PROXY="${NO_PROXY:-}" ${ca:+-v "$ca:/ca.crt:ro" -e SSL_CERT_FILE=/ca.crt} \
  "$trivy" fs --quiet --format json --output /out/trivy.json --scanners vuln,misconfig,secret,license --severity MEDIUM,HIGH,CRITICAL \
  --skip-dirs '**/node_modules' --skip-dirs scans/.tools --skip-dirs lab/.state /src
wait

status=0
python3 "$here/judge.py" "$top" "$out" || status=1
for f in "$out"/*.exit; do
  name=$(basename "$f" .exit)
  case "$name:$(cat "$f")" in
    gosec:0 | gosec-hosted:0 | semgrep:0 | trivy:0) ;; # judge.py covers these.
    *:0) echo "clean     $name" ;;
    *) echo "FINDINGS  $name, or it could not run. See scans/out/$name.txt"; status=1 ;;
  esac
done
exit $status
