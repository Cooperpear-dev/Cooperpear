# Releases

## What a release holds

| File | What it is |
| --- | --- |
| `cooperpear-gateway-linux-amd64`, `-arm64` | The gateway |
| `cooperpear-guard-linux-amd64`, `-arm64` | The guard |
| `cooperpear.spdx.json` | The SBOM: every Go module in the programs, with versions |
| `versions.json` | The newest version, and the oldest versions with no known serious security hole. Gateways read it |
| `SHA256SUMS` | Checksums of the files above and the licence |
| `SHA256SUMS.sigstore.json` | The signature on `SHA256SUMS` |

## How the signature works

There is no signing key to steal. GitHub vouches for the release workflow, and Sigstore gives it a certificate that lasts ten minutes. The certificate names this repository, the workflow file and the version tag. The signature goes into a public log.

`install.sh` refuses a program unless that exact workflow signed it for that exact version.

This shows the file came from our release workflow. It does not show that the code is free of flaws. Someone who takes over the GitHub account could change `install.sh` or sign a bad release.

## Check one by hand

With [cosign](https://github.com/sigstore/cosign) 3.1.3 or newer:

```
V=v0.1.0
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity "https://github.com/Cooperpear-dev/cooperpear/.github/workflows/release.yml@refs/tags/$V" \
  SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

## Make a release

1. Set the new version in `internal/version/VERSION`. Move the changes in `CHANGELOG.md` under it.
2. If the release fixes a serious security hole, set the first safe versions in `release/safe.json`. Every gateway then marks older ones as urgent.
3. Check `test/compat/supported.txt` against the rule in [UPDATES.md](UPDATES.md#how-long-a-version-is-supported). Merge all of that to `main`.
4. Push a tag: `git tag v0.1.0 && git push origin v0.1.0`.
5. The workflow runs every test, slow ones included, then builds, signs and makes a draft release. It stops if any test fails or `scripts/launch-check.sh` finds a gap.
6. Read the draft and publish it. People are told within a day. Servers with automatic updates install it from the third day, so withdraw a bad release before then.
7. Add the tag to `test/compat/supported.txt`. Set `internal/version/VERSION` to the next version.

It runs only in the public repository, because signing puts the repository's name in a public log.

When you change the cosign version, change it in both `install.sh` and `.github/workflows/release.yml`.
