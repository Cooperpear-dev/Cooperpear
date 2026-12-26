#!/bin/bash
# SPDX-License-Identifier: AGPL-3.0-only
# Runs inside the throwaway container. Makes one release look like the latest,
# with stand-ins for curl, for the checksum of cosign, and for cosign itself.
# test/release/run.sh tests install.sh with the real cosign.
# Usage: fake-release.sh VERSION, or off.
set -eu
# This folder comes first in the path that an update uses.
rm -f /usr/local/sbin/curl /usr/local/sbin/sha256sum
[ "$1" != off ] || exit 0
served=/srv/release
rm -rf "$served"
mkdir -p "$served"
case "$(uname -m)" in x86_64) arch=amd64 ;; *) arch=arm64 ;; esac
for part in guard gateway; do cp "/src/$part-$1" "$served/cooperpear-$part-linux-$arch"; done
(cd "$served" && /usr/bin/sha256sum -- * > SHA256SUMS)
echo bundle > "$served/SHA256SUMS.sigstore.json"
printf '#!/bin/sh\n[ ! -e /tmp/bad-signature ]\n' > "$served/cosign-linux-$arch"
cat > /usr/local/sbin/curl <<S
#!/bin/bash
out= url=
while [ \$# -gt 0 ]; do case "\$1" in -o) out=\$2; shift ;; https://*) url=\$1 ;; esac; shift; done
case "\$url" in
  */releases/latest) echo "https://github.com/x/releases/tag/$1" ;;
  *) cp "$served/\${url##*/}" "\$out" ;;
esac
S
cat > /usr/local/sbin/sha256sum <<'S'
#!/bin/bash
line=$(cat)
case "$line" in */cosign) exit 0 ;; esac
exec /usr/bin/sha256sum "$@" <<<"$line"
S
chmod 0755 /usr/local/sbin/curl /usr/local/sbin/sha256sum
