# CooperPear: a fresh break attempt

Reviewer: a fresh Claude session, 26 December 2026. The same AI wrote the code.
Scope read: cmd/, internal/, deploy/, docs/THREAT_MODEL.md only. I did not read
attacks/, the existing report, STATUS, PHASE_0, PR threads or project memory,
so that they did not steer the review.

This is not an audit and no independent audit has been done. It is one AI
session's attempt to break the design in throwaway containers.

## Result in one line

I could not break any boundary the threat model promises. Every attack I tried
was refused. No reproducible vulnerability found.

## How I tested

- Debian 12 container with real systemd and sshd (cgroup v1 host).
- Installed the guard, reached it over real SSH through the forced command as
  the gateway would (ed25519 key, from="127.0.0.1").
- Drove it with raw JSON requests in read-only, allowlist and shell modes.
- Exercised the access (JWT) and approvals packages against a local JWKS with
  a throwaway harness inside the module.
- `go vet`, full `go test ./...`, and 30s each of FuzzParsePolicy and
  FuzzParseReply. All pass, no panics.

## What held (attack -> outcome)

Guard / forced command
- Explicit SSH command ("id", "/bin/bash") -> refused: "this key can only talk
  to the guard" (SSH_ORIGINAL_COMMAND != "guard").
- PTY request -> forced command replaces it, no shell.
- Port forward (-L) and -N -> refused, DisableForwarding holds.

Read-only file boundary
- `..` traversal -> bad_request (clean-abs check).
- Symlink inside an allowed dir pointing out (/srv/secret, /etc/shadow) ->
  denied (openat2 RESOLVE_NO_SYMLINKS; shadow also in deny list).
- Hard link in an allowed dir to an outside file -> denied (Nlink > 1).
- FIFO / special file -> denied (regular files only).
- Binary file -> denied (NUL detected).
- Absolute path outside policy, and denied trees (/etc/shadow) -> denied.

Allowlist mode
- Free command -> denied ("free commands are not turned on").
- Named action -> runs only its fixed argv; arguments never come from the
  request. Unknown action -> denied.

Shell mode (the weakest promised mode)
- Commands run as `cooperpear-run`, a separate user with no sudo rights.
- `sudo` to root / `sudo -l` -> password required, nothing allowed.
- Reading or writing the policy, reading /var/log/cooperpear, reading the SSH
  host private key, listing /var/lib/cooperpear (guard state, job output,
  rate file) -> all permission denied.
- Connecting to the audit socket to forge entries -> permission denied (socket
  0600 cooperpear:root; run user is neither).
- A `setsid` double-forked daemon survived 0 seconds past the call: the
  subreaper + killDescendants + idle sweep reaped it. No lingering run-user
  processes.
- Guard `lock` cut off a running 20s command within ~2s and killed its procs.
- Audit log is root:root 0600 in a root:root 0750 dir, so the guard user
  (cooperpear) can append through the socket but cannot truncate or delete
  old entries. Matches the design.
- run-action with sudo=true runs the fixed argv as root (expected, allowlisted).

Gateway sign-in (access package)
- alg=none, HS256 alg-confusion with the public modulus as secret, attacker key
  with the same kid, unknown kid, wrong issuer, wrong audience, expired, wrong
  token type, service token with no email, empty email, email as a JSON array,
  email not in the allowlist, duplicate assertion header -> all refused.
- Valid token and an upper-case allowed email (normalised) -> accepted, correct.

Approvals (approvals package)
- Use before approve -> refused.
- Approve one request, then try to spend it on a different command or a
  different server/host key -> "approval is for a different request".
- Correct use works exactly once; replay -> "already been used".

Installers / uninstallers
- Install refuses to touch a pre-existing cooperpear user or /etc/cooperpear it
  did not create.
- Bad -from (0.0.0.0) and bad -key rejected before any change.
- Clean install then uninstall removes both users, /etc/cooperpear, the sudoers
  drop-in, the sshd drop-in and the state dirs; `visudo -c` still valid after.

## Low / informational (not vulnerabilities)

L1. Redaction is best effort, as the docs say. In my test `user:pass@ssh`
    (no scheme://) passed through uncredacted, while the AWS key and the
    OpenSSH private-key block were redacted. Working as documented; worth a
    fixture in the test suite so the "never a guarantee" wording stays honest.
L2. /etc/cooperpear/authorized_keys is world-readable (0644). It holds only the
    gateway's public key with restrict/from=/command=, so nothing secret leaks.
    Expected, noted for completeness.

## What I did NOT reproduce (treat as unproven)

- Full gateway end to end behind a real Cloudflare Tunnel + Access. I tested the
  JWT and approval logic directly, not the live tunnel, the Cloudflare IP rule,
  or token lifetimes. The docs already call the IP rule weak and untested.
- The "hacked gateway" case: by definition that is root on the gateway holding
  the SSH key, which the threat model already accepts. I confirmed only that the
  guard policy still constrains each mode as the table claims.
- systemd slice limits (TasksMax/MemoryMax). The host is cgroup v1, so a
  container cannot enforce them. Per-request process reaping worked; the slice
  cap needs checking on a cgroup v2 host.
- The audit socket under real systemd socket activation at scale; I verified the
  permissions, peercred allow-list and that the run user cannot connect.

## Suggested next steps for the fixes/report thread

- Add a redaction fixture covering a format that is intentionally missed, to
  keep the "best effort, never a guarantee" claim backed by a test.
- Verify the user slice limits on a cgroup v2 host (already flagged).
- Keep the "hacked gateway" and Cloudflare-IP-rule caveats prominent in the
  public docs; nothing here lets me soften them.
