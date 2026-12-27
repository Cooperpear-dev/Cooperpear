# Findings

What got through. The security report, docs/SECURITY_REPORT.md, draws on this.

A fresh reviewer, working from the code and threat model alone, broke no boundary and found no reproducible vulnerability. Its two low notes are in the report.

Severity is our own view. High would mean an attacker gets past the policy, gets the key, or changes the policy or audit log. Nothing so far does that.

Last full run: 26 December 2026, on f17af9d, which has the guard, the gateway and both installers. 152 held and none got through. Approvals were attacked afterwards, on 2d0e6d2 and 08cf283 (PR 7).

## Open

None.

The gateway's own docs also list a gap that has no attack yet: a call that does not fit a tool's schema is refused but leaves no audit entry.

## Fixed

Each one was attacked again after the fix, and held. The commits and pull requests named here are in the private repository where the work is done, so they don't open from here.

| Attack | Severity | What happened | Fixed in |
| --- | --- | --- | --- |
| `out-hide-escape` | Medium | An unfinished escape code in a log hid every later line from Claude, with no sign that anything was missing. Anyone who could write to the log could do it | 9b20c83 |
| `out-hide-key` | Medium | A fake private key header in one log line made redaction hide every later line | 9b20c83 |
| `path-lease` | Medium | The owner of a readable file could hold a lease on it. The guard then hung for 45 seconds | 9b20c83 |
| `flood-connections` | Medium | Nothing capped unfinished requests. 160 of them kept over 130 guards running at once | 9b20c83 |
| `shell-outlive-cron` | Medium | In shell mode, `cron` and `at` ran work after a lock | 8fe5bfe |
| `shell-many-processes` | Medium | In shell mode, one command could start 1,000 processes. The limit holds on cgroup v2, which GitHub's machines use. The lab cannot enforce it on cgroup v1 | 8fe5bfe |
| `action-hang` | Medium | A program started by a root action outlived the action's time limit | bd869e2 |
| `FuzzAllowRead` | Low | The built-in block list missed names such as `.env_backup` and `.env0`. They were readable if the policy allowed their folder | PR 16 |
| `shell-outlive-cron` | Medium | In shell mode, a command could give its user a copy of systemd that starts at boot. It brought work back after a lock. Found by the second security review | PR 22 |
| None | Low | The block list missed copies of secret files, such as `server.key.old` and `credentials.bak`. Found by the second security review | PR 22 |
| `out-invisible` | Low | Some invisible characters got through, including ones that can carry hidden text | 9b20c83 |
| `path-hardlink-race` | Low | A user on the target could get the guard to read their own file from outside the allowed folders, by removing a hard link at the right moment | 9b20c83 |
| `req-repeated-field`, `gw-repeated-argument` | Low | A field given twice was accepted, and the last one was used | 9b20c83, 2bb36a4 |
| `audit-silent` | Low | On the target, an attempt to skip the forced command left no audit entry. Nor did a request while locked | 9b20c83 |
| `gw-audit` | Low | On the gateway, a signed-in request with the wrong Host left no audit entry | 2bb36a4 |
| `gw-audit-secret` | Low | A password typed in a command reached the gateway's audit log | 63a9047 |
| `install-bad-options` | Low | Uninstalling a guard that was never used left its audit log behind | 034b57e |
| `install-uninstall` | Low | Uninstall printed file names as they are. In shell mode Claude could name a file so that it wrote a false line on the administrator's screen | 8d6917a |
| `install-shared-folder` | Low | If another group could write to `/usr/local/bin`, as on some older Debian servers, install gave no warning. Members of that group could then replace the guard, which `sudo` runs as root | 8d6917a |
| `install-gw-uninstall` | Low | Uninstalling the gateway with `-keep-logs` left the audit log owned by a deleted user's number. A new user could be given that number, and could then change the log | 9c55a8b |
| `install-gw-in-the-way`, `install-in-the-way` | Low | The gateway's installer replaced a file that was already at `/etc/logrotate.d/cooperpear-gateway`, and uninstall deleted it. The guard's installer did the same with its two systemd files | 9c55a8b, ef392e9 |
| `approve-audit` | Low | Two answers to one approval at the same moment were both logged, though only one counted. It was also found while building | 08cf283 |
