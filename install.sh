#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Downloads one CooperPear program, checks that this project's release workflow
# signed it, and leaves it in the current folder. It needs no root and installs
# nothing. Usage: sh install.sh gateway|guard [VERSION]
# "sh install.sh latest" only prints the newest version.
set -eu

repo=Cooperpear-dev/cooperpear
cosign_version=v3.1.7
cosign_amd64=51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe
cosign_arm64=c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977

fail() { echo "install.sh: $*" >&2; exit 1; }
get() { curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o "$2" "$1" || fail "could not download $1"; }

valid() { echo "$1" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?' || fail "there is no release called '$1'"; }
newest() {
  latest=$(curl -fsSLI --proto '=https' --tlsv1.2 -o /dev/null -w '%{url_effective}' "https://github.com/$repo/releases/latest") ||
    fail "could not find the latest release"
  valid "${latest##*/}"
  echo "${latest##*/}"
}

# Everything runs from main, so a download that is cut short does nothing.
main() {
  case "${1:-}" in
    gateway | guard) program=cooperpear-$1 ;;
    latest) newest; return ;;
    *) fail "say which program you want: sh install.sh gateway, or sh install.sh guard" ;;
  esac
  version=${2:-}
  [ "$(uname -s)" = Linux ] || fail "CooperPear runs on Linux only"
  case "$(uname -m)" in
    x86_64) arch=amd64 cosign_sum=$cosign_amd64 ;;
    aarch64) arch=arm64 cosign_sum=$cosign_arm64 ;;
    *) fail "there is no build for $(uname -m)" ;;
  esac
  for tool in curl sha256sum; do
    command -v "$tool" >/dev/null || fail "please install $tool first"
  done
  [ ! -e "$program" ] || fail "$program is already in this folder. Move it away first"

  if [ -z "$version" ]; then
    version=$(newest)
  fi
  valid "$version"

  work=$(mktemp -d)
  trap 'rm -rf "$work"' EXIT
  trap 'exit 1' HUP INT TERM
  file=$program-linux-$arch
  from=https://github.com/$repo/releases/download/$version

  echo "Downloading $program $version"
  get "$from/$file" "$work/$file"
  get "$from/SHA256SUMS" "$work/SHA256SUMS"
  get "$from/SHA256SUMS.sigstore.json" "$work/bundle"

  echo "Checking the signature with cosign $cosign_version, a download of about 150 MB"
  get "https://github.com/sigstore/cosign/releases/download/$cosign_version/cosign-linux-$arch" "$work/cosign"
  echo "$cosign_sum  $work/cosign" | sha256sum -c --quiet - >/dev/null 2>&1 || fail "cosign has the wrong checksum. Nothing was kept"
  chmod 0700 "$work/cosign"
  # Only the release workflow, run for this exact version, may have signed it.
  HOME=$work "$work/cosign" verify-blob --bundle "$work/bundle" \
    --certificate-oidc-issuer https://token.actions.githubusercontent.com \
    --certificate-identity "https://github.com/$repo/.github/workflows/release.yml@refs/tags/$version" \
    "$work/SHA256SUMS" >"$work/log" 2>&1 || {
    cat "$work/log" >&2
    fail "the signature is not valid. Nothing was kept"
  }
  want=$(awk -v f="$file" '$2 == f { print $1 }' "$work/SHA256SUMS")
  [ -n "$want" ] || fail "$file is not in the signed list. Nothing was kept"
  echo "$want  $work/$file" | sha256sum -c --quiet - >/dev/null 2>&1 || fail "$file has the wrong checksum. Nothing was kept"

  chmod 0755 "$work/$file"
  mv "$work/$file" "$program"
  echo "Signature and checksum are right. Saved ./$program"
}

main "$@"
