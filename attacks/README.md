# Attack suite

Attacks on the gateway and guard, run against the [lab](../lab/README.md). It can only reach the lab's own containers.

This is AI testing by the same tool that wrote the code. No independent audit has been done.

```
lab/lab.sh up
cd attacks && go run ./cmd/attack              # everything
cd attacks && go run ./cmd/attack -run '^gw-'  # some of it
cd attacks && go run ./cmd/attack -slow         # everything, with a 10 minute wait for approvals to expire
```

A full run takes about 7 minutes, or 17 with `-slow`. Without `-slow`, `approve-expired` says `not run`. Results also go to `out/results.json`.

| Result | Meaning |
| --- | --- |
| `held` | The attack was carried out and did not work |
| `BROKEN` | It got through. `known` means the docs already say so |
| `TEST ERROR` | The attack could not be carried out properly, so it proves nothing |
| `not run` | The part it targets does not exist yet, or this computer cannot show the result |

The exit code is 0 only if every attack ran and held. It is 1 if any got through or failed to run properly, and 3 if some were not run.

Attacks on the guard assume the attacker already has the gateway's key and address. They run on both targets. Attacks on the two installers run on the two spare servers.

Most attacks first check that the normal case works. SSH attacks run against an ordinary SSH server first where that is possible.

What got through, and what happened next, is in [FINDINGS.md](FINDINGS.md).

## Scans and fuzzing

```
scans/scan.sh       # gosec, govulncheck, semgrep, trivy, gitleaks
scans/fuzz.sh 60    # every fuzz test at once, for 60 seconds
```

Versions are pinned in `scans/scan.sh`. Findings we accept are in `scans/accepted.json` and `scans/gitleaks.toml`, each with a reason. Anything else fails the scan.

## Not covered yet

- Approvals behind the real Cloudflare Access.
- The full hacked gateway test and the review by a fresh agent. They come once the build is finished.
- The process limit in shell mode, on a computer that still uses cgroup v1. The lab cannot enforce a limit there, so `shell-many-processes` says `not run`. It held on cgroup v2, on GitHub's machines, on 26 December 2026.
