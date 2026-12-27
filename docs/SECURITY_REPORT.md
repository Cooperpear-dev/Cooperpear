# Security report

Last updated: 27 December 2026.

This is AI testing by the same tool that wrote the code. No independent audit has been done. Treat it as a record of what was tried, not as a promise that the system is safe.

## What was tested

The guard, the gateway, both installers and approvals, as merged into `main`. The code under test was the build finished on 26 December 2026.

The attacks ran against a disposable lab, never a real server, Cloudflare, Anthropic or anyone else's system. A short list of safe checks also ran on our own live install. See [Live install](#live-install). The lab is in `lab/`. It builds a gateway, two servers with the guard (Ubuntu 26.04 and Debian 13), two empty servers for the installers, a stand-in for Cloudflare Access, and a machine with no right to connect. The lab's own containers are the only thing the attacks can reach.

## Method

Five things. The first four are kept in the repo and repeatable.

1. **Scans.** `scans/scan.sh` runs gosec, govulncheck, semgrep, trivy and gitleaks. Findings we judged not to be real are listed in `scans/accepted.json` and `scans/gitleaks.toml`, each with a reason. Anything else fails the scan. At the last run, nothing failed.
2. **Fuzzing.** `scans/fuzz.sh` runs every fuzz test at once: the request parser, the policy parser, the path checks, the gateway's reply parser, the text cleaning and the body checks. No failures.
3. **Attacks.** `attacks/` holds 100 attacks against the guard, the gateway and both installers. Each one is carried out for real and then checked. It can only reach the lab's own containers. The brief's list is covered: forged and wrong tokens, reaching the gateway without the tunnel, command and argument injection, path traversal and symlink races, reading the key and the policy, changing the policy or audit log from shell mode, port forwarding and terminals, the stolen key from another address, a changed host key and DNS rebinding, self-targeting, approvals, log injection, large output, endless jobs and floods.
4. **Hacked gateway.** The `hacked-gateway` attack states the threat model's section 4 table and checks it on each target in each mode. Because the guard attacks all connect with the gateway's own key, they already run from the hacked-gateway position.
5. **A fresh reviewer.** A separate session that had seen only the code and the threat model, not the attacks or this report, tried to break the design in its own containers. Its write-up is in [security/fresh-review-2026-12-26.md](security/fresh-review-2026-12-26.md). This is still the same tool that wrote the code, not an outside auditor.

At the last full run, every attack held except two marked "not run". Both held in separate runs: `approve-expired`, which waits for approvals to end and needs `-slow`, and `shell-many-processes`, which needs a cgroup v2 host. `scripts/test.sh full` now runs both on a cgroup v2 computer.

## Findings

The attacks and reviews found 22 problems. None was high severity. High would mean getting past the policy on a target, reading the SSH key, or changing the policy or audit log. Nothing did that.

Every finding is fixed, and each was attacked again after the fix and held. The full list, with the commit that fixed each one, is in [attacks/FINDINGS.md](../attacks/FINDINGS.md). In short:

- Eight were medium: a log could hide later lines from Claude with an escape code or a fake key header; a lease on a file could hang the guard; nothing capped unfinished requests; `cron` and `at` could run work after a lock, and so could a copy of systemd that starts at boot; one command could start 1,000 processes; a root action's children could outlive its time limit.
- Fourteen were low: the built-in block list missing copies and odd names of secret files, invisible characters in output, a hard-link race that read one extra file, a repeated field taking the second value, a few actions leaving no audit entry, a password reaching the gateway's log, several installer problems, and a double audit entry when two people answered one approval at once.

The scans and fuzzing found nothing beyond what the accept lists explain.

The fresh reviewer broke no boundary the threat model promises. Every attack it tried was refused. It left two notes, neither a vulnerability:

- Redaction let `user:pass@host` through when the text had no `scheme://`, while it hid an AWS key and a private key block. This is the best-effort behaviour the docs describe. `TestRedactKnownMisses` (f606b2d) now records two formats we knowingly miss, so the "never a guarantee" wording stays backed by a test. Redaction itself did not change.
- `/etc/cooperpear/authorized_keys` is world-readable. It holds only the gateway's public key, with `restrict`, `from=` and `command=`, so nothing secret is in it. `sshd` reads it as the `cooperpear` user, so that user must be able to read it. Accepted as it is.

## Live install

On 26 December 2026 we ran a short list of checks on our own live gateway and one server in `read-only` mode, behind real Cloudflare Access and a real tunnel. Every check that ran gave the expected result. These are a few safe checks, not the attack suite:

- The gateway's ports were closed to the internet. Made-up tokens were refused, and so was a request with no token sent straight to the gateway.
- With the gateway's own key, the server refused commands, actions, jobs, a terminal, port forwarding, file transfer and private files.
- The gateway refused itself as a target, and refused a wrong host key.
- Lock, unlock, revoke and restore worked, and so did a restart of the gateway.
- The two audit logs matched. The process limit was set, but not tested with a flood.

## Remaining risks

- **A hacked gateway.** If an attacker gets root on the gateway, they hold the SSH key and every target's address. They can skip sign-in, approvals, rate limits, redaction and the gateway's own audit log, and they already have the right address. What still holds is set on each target by the guard: they cannot get past the policy, and in `read-only` or `allowlist` mode they cannot run a free command. The target's own audit log, written by a separate root-owned service, keeps its old entries. Approvals do not protect against this, and the docs say so.
- **The process limit in shell mode.** The installer sets a systemd limit on how many processes the guard's user can start. `shell-many-processes` held on GitHub's test machines on 26 December 2026, which use cgroup v2. A server that still uses cgroup v1 may not enforce the limit.
- **Claude and your browser.** If Claude controls a browser where you are signed in to the approval page, it can press the button. The page cannot stop this.
- **A named action that changes.** You approve an action by name. What the name runs is set in the policy on the server, not on the approval page.
- **Redaction.** The gateway hides things in output and logs that look like secrets. This misses things and is not a guarantee. Keep real secrets out of the policy and out of paths the policy allows.

## Not tested

- Attacks against the real Cloudflare Access or tunnel, Anthropic's systems, or a live server. The lab stands in for Access with a local key. The live install had only the checks above.
- On the live install: approvals, uninstalling, an email that isn't allowed, and the end of the 24 hour sign-in.
- Kernel attacks. The lab's containers share the host kernel.
- A local root exploit on a target from `shell` mode. The design assumes `shell` mode can be a starting point for one.
- The process limit above, on a server that uses cgroup v1.
- The Cloudflare rule for Anthropic's addresses, beyond one refused call from another address and working calls from Claude. It is an extra layer only.
