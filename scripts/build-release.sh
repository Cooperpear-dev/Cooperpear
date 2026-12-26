#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds everything a release holds, except the signature, into dist/.
# Usage: scripts/build-release.sh VERSION. Needs Go and Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?say which version, for example v0.1.0}
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || { echo "$version is not a version like v0.1.0" >&2; exit 2; }
trivy=$(sed -n 's/^trivy=//p' scans/scan.sh) # One pinned copy for scans and releases.
rm -rf dist
mkdir dist
for arch in amd64 arm64; do
  for part in gateway guard; do
    CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath \
      -ldflags "-s -w -X main.version=$version -X cooperpear/internal/guard.Version=$version" \
      -o "dist/cooperpear-$part-linux-$arch" "./cmd/cooperpear-$part"
  done
done
# Read from the finished programs, so it lists what is really in them.
docker run --rm --network none -v "$PWD/dist:/dist" "$trivy" rootfs --quiet --offline-scan --skip-version-check \
  --format spdx-json --output /dist/cooperpear.spdx.json /dist
[ "$(id -u)" = 0 ] || sudo chown "$(id -u):$(id -g)" dist/cooperpear.spdx.json
for module in $(go list -deps -f '{{with .Module}}{{if .Version}}{{.Path}}{{end}}{{end}}' ./cmd/... | sort -u); do
  grep -q "\"$module\"" dist/cooperpear.spdx.json || { echo "The SBOM does not list $module" >&2; exit 1; }
done
cp LICENSE dist/
# Gateways read this to tell people about updates. A person sets the safe
# versions in release/safe.json.
jq -e --arg latest "$version" '{latest: $latest} + {safe_guard, safe_gateway} | select(all(.[]; type == "string"))' release/safe.json > dist/versions.json
(cd dist && sha256sum -- * > SHA256SUMS)
