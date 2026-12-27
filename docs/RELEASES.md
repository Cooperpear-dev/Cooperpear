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

## The guard for the hosted version

The hosted version's guard comes from `cooperpear.com/guard`, not from GitHub. It is built from the same code, with that address built in, and gets its updates there. So the two builds of one version have different checksums.

A list there names the newest version and its checksums. A key kept outside Cloudflare signs the list, and `release/guard-keys.txt` holds the public halves of that key and a spare. An installed guard refuses an update unless one of them signed the list. This protects updates. It does not protect a first install, which trusts the site.

A guard you install from GitHub never looks there.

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
4. Run `scripts/test.sh full` on that exact commit, on a throwaway computer with cgroup v2. Stop if anything fails. GitHub runs no tests, so nothing else will catch it.
5. Push a tag: `git tag v0.1.0 && git push origin v0.1.0`. That starts nothing by itself.
6. Start the build: **Actions > Release > Run workflow**, and choose the tag, not a branch. It takes a few minutes. It builds, signs and makes a draft release, and stops if `scripts/launch-check.sh` finds a gap.
7. Read the draft and publish it. People are told within a day. Servers with automatic updates install it from the third day, so withdraw a bad release before then.
8. Add the tag to `test/compat/supported.txt`. Set `internal/version/VERSION` to the next version.

It runs only in the public repository, because signing puts the repository's name in a public log.

This is the only thing we run on GitHub, and only by hand. It has to be there for the signature above. The other ways are a signing key that someone must keep safe, or a person's own sign-in, which puts their email address in the public log.

When you change the cosign version, change it in both `install.sh` and `.github/workflows/release.yml`.
