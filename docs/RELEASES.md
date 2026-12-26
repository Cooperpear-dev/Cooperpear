# Releases

## What a release holds

| File | What it is |
| --- | --- |
| `cooperpear-gateway-linux-amd64`, `-arm64` | The gateway |
| `cooperpear-guard-linux-amd64`, `-arm64` | The guard |
| `cooperpear.spdx.json` | The SBOM: every Go module in the programs, with versions |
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

1. Move the changes in `CHANGELOG.md` under the new version, and merge that to `main`.
2. Push a tag: `git tag v0.1.0 && git push origin v0.1.0`.
3. The workflow runs every test, slow ones included, then builds, signs and makes a draft release. It stops if any test fails or `scripts/launch-check.sh` finds a gap.
4. Read the draft and publish it.

It runs only in the public repository, because signing puts the repository's name in a public log.

When you change the cosign version, change it in both `install.sh` and `.github/workflows/release.yml`.
