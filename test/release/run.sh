#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Builds a release and tests install.sh against it. A stand-in for curl serves
# the files, and a stand-in for cosign accepts one signature. The real cosign
# is only used to prove that a made-up signature is refused.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fails=0
pass() { echo "ok    $1"; }
fail() { echo "FAIL  $1"; echo "      got: ${2:0:900}"; fails=$((fails + 1)); }

scripts/build-release.sh v9.9.9 || { echo "The release build failed."; exit 1; }
case "$(uname -m)" in x86_64) arch=amd64 ;; *) arch=arm64 ;; esac
for part in gateway guard; do
  dist/cooperpear-$part-linux-$arch version | grep -q 'v9\.9\.9' && pass "$part knows its version" || fail "$part knows its version" ""
done
jq -e '.latest == "v9.9.9" and (.safe_guard | startswith("v")) and (.safe_gateway | startswith("v"))' dist/versions.json >/dev/null && grep -q " versions.json$" dist/SHA256SUMS && pass "it says which versions are safe" || fail "it says which versions are safe" "$(cat dist/versions.json)"
(cd dist && sha256sum -c --quiet SHA256SUMS) && pass "checksums match" || fail "checksums match" ""

real=$(command -v curl)
mkdir "$work/bin"
cat > "$work/bin/curl" <<S
#!/bin/bash
out= url=
while [ \$# -gt 0 ]; do case "\$1" in -o) out=\$2; shift ;; https://*) url=\$1 ;; esac; shift; done
case "\$url" in
  */releases/latest) echo "https://github.com/x/releases/tag/v9.9.9" ;;
  *sigstore/cosign*) [ -e $work/fake-cosign ] && cp $work/fake-cosign "\$out" || $real -fsSL -o "\$out" "\$url" ;;
  *) cp "$work/served/\${url##*/}" "\$out" ;;
esac
S
chmod +x "$work/bin/curl"
printf '#!/bin/sh\necho "$*" > %s/cosign-args\ngrep -qx good "$3"\n' "$work" > "$work/fake"
sum=$(sha256sum "$work/fake" | cut -d' ' -f1)
# Only the pinned checksum of cosign differs from the real script.
sed -E "s/^(cosign_(amd64|arm64))=.*/\1=$sum/" install.sh > "$work/install.sh"

fresh() {
  rm -rf "$work/served" "$work/in"
  mkdir "$work/in"
  cp -r dist "$work/served"
  echo good > "$work/served/SHA256SUMS.sigstore.json"
  cp "$work/fake" "$work/fake-cosign"
}
run() { (cd "$work/in" && PATH="$work/bin:$PATH" sh "${script:-$work/install.sh}" "$@" 2>&1); }
refuses() {
  local name=$1 want=$2 out
  shift 2
  if out=$(run "$@"); then fail "$name" "it was accepted: $out"; return; fi
  grep -q "$want" <<<"$out" && [ -z "$(ls -A "$work/in")" ] && pass "$name" || fail "$name" "$out"
}

fresh
out=$(run gateway) && cmp -s "$work/in/cooperpear-gateway" "dist/cooperpear-gateway-linux-$arch" && pass "a good release is saved" || fail "a good release is saved" "$out"
grep -q -- '--certificate-identity https://github.com/[^ ]*/cooperpear/.github/workflows/release.yml@refs/tags/v9.9.9 ' "$work/cosign-args" &&
  pass "the signer must be the release workflow for that version" || fail "the signer must be the release workflow for that version" "$(cat "$work/cosign-args")"
[ "$(run latest)" = v9.9.9 ] && pass "it can say which version is the newest" || fail "it can say which version is the newest" "$(run latest)"
out=$(run gateway) && fail "it does not replace a file" "$out" || pass "it does not replace a file"
fresh; echo x >> "$work/served/cooperpear-guard-linux-$arch"; refuses "a changed program" "wrong checksum" guard
fresh; echo bad > "$work/served/SHA256SUMS.sigstore.json"; refuses "a bad signature" "signature is not valid" guard
fresh; rm "$work/served/SHA256SUMS.sigstore.json"; refuses "a missing signature" "could not download" guard
fresh; sed -i '/guard/d' "$work/served/SHA256SUMS"; refuses "a program that is not in the list" "not in the signed list" guard
fresh; echo x >> "$work/fake-cosign"; refuses "a changed cosign" "cosign has the wrong checksum" guard
fresh; refuses "an odd version" "no release called" guard '../../evil'
fresh; refuses "an unknown program" "say which program" other
fresh; rm "$work/fake-cosign"; script=$PWD/install.sh refuses "the real cosign refuses a made-up signature" "signature is not valid" guard

[ $fails = 0 ] && echo "All passed." || echo "$fails failed."
exit $((fails > 0))
