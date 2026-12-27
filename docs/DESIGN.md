# Guard design

This covers the guard, and what it and the gateway say to each other. The gateway has its own notes in `docs/GATEWAY.md`.

No independent audit has been done.

## State

- The guard is written. Unit tests pass.
- `test/guard-ssh/run.sh` tests it through a real SSH server, sudo and systemd. It passes on Debian 13, Ubuntu 24.04 and Ubuntu 26.04, with both the classic sudo and the newer `sudo-rs`.
- `cooperpear-guard install`, `limit`, `apply` and `uninstall` are written and tested in the same containers. Uninstall leaves nothing behind there.

## Module

One Go module called `cooperpear`. The public path is undecided, so it has no host name. Import the shared types from `cooperpear/internal/protocol`. `cooperpear/internal/clean` removes hidden characters and hides likely secrets. Both sides use it.

## What the gateway sends

One SSH session carries one request and one reply. A connection can carry several sessions, up to 4 at once. The guard handles 16 at once from all connections, then answers `busy`.

1. Open a session and run the command `guard`. sshd replaces it with the forced command. An empty command also works. Anything else is refused. Never ask for a terminal.
2. Write one JSON request to stdin, then close stdin. The guard waits 5 seconds for the whole request.
3. Read one JSON reply from stdout, up to `protocol.MaxReplyBytes` (1 MiB).

The exit status is 0 even when the reply is an error. If there is no valid reply, treat the request as failed with an unknown result. It may have run.

| Limit | Value |
| --- | --- |
| Request | 64 KiB |
| Reply | 1 MiB |
| Command | 8 KiB |
| Path | 4 KiB |
| Direct call | 45 seconds, plus about 5 to stop a hung program |

Every request has these fields:

| Field | Meaning |
| --- | --- |
| `v` | Protocol version, 1 or 2. The reply uses the same one. |
| `id` | Request ID chosen by the gateway. 1 to 64 letters, digits, `_` or `-`. Make it random. Both audit logs record it, so use it to match them. |
| `actor` | The signed-in email. Printable ASCII, no spaces, up to 254 bytes. The guard records it and cannot check it. |
| `op` | The operation. |

Version 1 is frozen. A test fails if a field, operation or error code is added to it. [UPDATES.md](UPDATES.md#how-to-change-what-they-say-to-each-other) says how to add one.

Version 2 adds two fields. `always_ask`, on an action in `info`, says that the server runs it only with an approval. `approved`, on `run_action` or `start_job` with an action, says that the owner approved this one run. The guard refuses a marked action without it, in either version. It can't check the claim, so this stops a mistake or a setting on the gateway, not a hacked gateway. The gateway asks for `info` in version 1 first, then in version 2 if the guard is v0.1.0 or newer.

A field that does not belong to the operation is refused. So is an unknown, repeated or wrongly cased field.

| `op` | Fields | Reply |
| --- | --- | --- |
| `info` | none | `info` |
| `status` | none | `status` |
| `read_logs` | `source`, `lines` | `text` |
| `read_file` | `path`, then `lines` for the end of the file, or `offset` and `limit` in bytes | `text` |
| `run_action` | `action` | `run` |
| `run_command` | `command` | `run` |
| `start_job` | `action` or `command` | `job` |
| `job_status` | `job` | `job` |
| `job_output` | `job`, `offset`, `limit` | `job` and `text` |

Example:

```json
{"v":1,"id":"k3J9","actor":"will@example.com","op":"read_logs","source":"web","lines":50}
{"v":1,"id":"k3J9","text":{"content":"...","truncated":true}}
```

A reply has `error` or a result, never both. `error.code` is `bad_request`, `denied`, `locked`, `rate_limited`, `not_found`, `busy` or `internal`. A reply can carry a `warning`. If the request could not be read, `id` is empty.

To read on, send `next_offset` back as `offset`. When it is absent, you are at the end. While a job runs, `next_offset` is always there and `content` can be empty.

The gateway must treat replies as hostile. Read up to the limit, use `protocol.StrictUnmarshal`, and check that `id` matches.

## Modes

| Mode | Allows |
| --- | --- |
| `read-only` | status, named logs, files in allowed folders. The default. |
| `allowlist` | the same, plus named actions |
| `shell` | the same, plus any command as `cooperpear-run`. Only that user's permissions limit it. |

The mode is the most the gateway may do here. The owner can choose less on the gateway's settings page, never more. `sudo cooperpear-guard limit read-only|allowlist|shell` changes the mode and the sudo rules together. No request can change it, so that a hacked gateway stops at the limit.

`sudo cooperpear-guard allow -folder PATH -log UNIT` adds a folder or a log to the policy, with the same checks as a policy written by hand. It rewrites the file with every default filled in. The gateway can only show this command to the owner. A yes on the gateway never opens a folder, because a hacked gateway could then open them too.

`sudo cooperpear-guard allow -action NAME -title 'TITLE' [-sudo] [-timeout SECONDS] [-always-ask] -- PROGRAM ARGUMENT...` adds one action. A web page can write this command for the owner to paste, but the page can't run it. The server shows the program and each argument in quotes, says whether it runs as root, and waits for a yes. So if a hacked page writes a harmful command, that line is the owner's chance to notice. The arguments are stored as a list and never pass through a shell. It refuses an action on a `read-only` server, a program that others can change, characters that can't be shown safely, and a name that is already used for something else.

The policy is `/etc/cooperpear/guard.json`. Unknown fields are refused. `test/guard-ssh/policy.json` is a full example. An action that can take over 45 seconds must be started as a job. Put `"always_ask": true` on one that must never run without an approval, such as a deploy. Run the same `allow` command again with `-always-ask` to add it later. Guards before v0.1.0 refuse a policy that has it, so update the guard first.

There is no approval field. Approvals happen on the gateway. The guard cannot tell a real approval from one made up by a hacked gateway, so a field here would promise too much. See [GATEWAY.md](GATEWAY.md#approvals).

## Target layout

Users:

| User | Shell | Purpose |
| --- | --- | --- |
| `cooperpear` | `/bin/sh`, password `*` | SSH login. Runs the guard. sshd needs a working shell to start a forced command. |
| `cooperpear-run` | `/usr/sbin/nologin` | Runs free commands. Cannot log in. |

Neither is in any extra group. To let the guard read a file, give `cooperpear` read permission on it.

| Path | Owner | Mode |
| --- | --- | --- |
| `/usr/local/bin/cooperpear-guard` | root:root | 0755 |
| `/etc/cooperpear/` | root:root | 0755 |
| `/etc/cooperpear/guard.json` | root:cooperpear | 0640 |
| `/etc/cooperpear/authorized_keys` | root:root | 0644 |
| `/etc/cooperpear/LOCKED` | root:root | 0644, exists only while locked |
| `/etc/sudoers.d/cooperpear` | root:root | 0440 |
| `/etc/ssh/sshd_config.d/10-cooperpear.conf` | root:root | 0644 |
| `/etc/systemd/system/cooperpear-audit.socket` and `cooperpear-audit@.service` | root:root | 0644 |
| `/etc/systemd/system/cooperpear-update.service` and `.timer` | root:root | 0644, exist only while automatic updates are on |
| `/var/lib/cooperpear-update/` | root:root | 0700, exists only during an update or while automatic updates are on |
| `/var/lib/cooperpear/` | cooperpear:cooperpear | 0700 |
| `/var/lib/cooperpear-run/` | cooperpear-run:cooperpear-run | 0700 |
| `/var/log/cooperpear/audit.log` | root:root | 0600, in a 0750 folder |

Both users are also listed in `/etc/cron.deny`, and in `/etc/at.deny` if it exists. A systemd file at `/etc/systemd/system/user-UID.slice.d/50-cooperpear.conf` limits their memory and processes. A link at `/etc/systemd/system/user@UID.service` for each user stops them running their own copy of systemd, which could bring work back after a lock.

The key entry:

```
restrict,from="192.0.2.10",command="/usr/local/bin/cooperpear-guard" ssh-ed25519 AAAA...
```

The sshd settings are in `deploy/guard/sshd-cooperpear.conf`. They repeat what the key entry says, for this user only.

Sudo rules come from the policy. Never write them by hand:

```
sudo cooperpear-guard apply
```

Each rule allows the guard to run itself with one fixed word and one name, such as `cooperpear-guard run-action restart-web` as root. The root copy reads the policy again and looks the name up. So an old rule for a removed action does nothing. In shell mode one more rule allows `cooperpear-guard shell-exec` as `cooperpear-run`.

Run `apply` after each policy change. `cooperpear-guard sudoers` prints the rules without changing anything.

## How each part holds

**Files.** The path must be absolute and clean, inside an allowed folder, and not on the built-in block list. The kernel then opens it with `openat2` and refuses any symbolic link in the path. Swapping a link in mid-request has no effect. Folders, devices and files with a second hard link are refused.

**Actions.** Arguments go straight to the program. No shell is involved. Only root may be able to change the program, or the guard refuses to run it. When an action ends or runs out of time, anything it left running is stopped. Start long-lived services through systemd instead.

**Commands.** The guard passes the command to `shell-exec` through sudo. That runs it as `cooperpear-run`, which cannot touch the guard, its state or its audit log. It gets a clean environment.

**Jobs.** The request returns a random ID at once. The work carries on after the connection closes. Up to 4 MiB of output is kept. Finished jobs go after 7 days, or once there are 50. A job is `lost` if it stopped without a result, for example after a reboot or a lock.

**Audit.** Systemd starts a short-lived writer as root for each entry. It checks that the sender is `cooperpear` or root, adds the time and user itself, and appends one JSON line. The guard writes before and after each request. If the first entry fails, nothing runs. The log is never deleted. At 1 GiB requests stop until root moves it aside.

**Lock.** `cooperpear-guard lock`, as root, blocks every request kills what both users are running, and stops root actions within a second or so. `cooperpear-guard unlock` undoes it. A file marks the lock, so it survives a reboot.

**Output.** Escape codes and invisible characters are removed first. Then values that look like secrets are hidden. This is best effort and will miss some.

## Install

On the target, as root:

```
sudo ./cooperpear-guard install -from 192.0.2.10 -key 'ssh-ed25519 AAAA...'
```

It asks for the limit, or takes `-limit`. It lists every change with the contents of each file, then waits for a yes. It stops if it finds a user or file with the same name that it did not make. It checks the sudo rules and sshd settings before using them. If the sshd settings are refused, or would change how root signs in, it puts them back.

To upgrade, run `sudo cooperpear-guard update`. It gets the latest release, checks its signature, then runs that release's `install`. You can also run `install` from a newer program yourself. It keeps the policy, key and address. Give `-from` and `-key` again to change those.

`cooperpear-guard uninstall` removes the users, key, rules, settings, audit log and program. Add `-keep-logs` to keep the audit log. It lists any other files the two users own and leaves them for you.

## Known limits

- A hacked gateway can use everything the policy allows, and can name any `actor`.
- Someone who gains control of the `cooperpear` user can add false audit entries. They cannot change or remove old ones.
- In `shell` mode a command can kill its own supervisor and outlive its time limit. The guard clears up as soon as nothing else is running.
- Work that an action hands to systemd, such as a service restart, carries on after a lock.
- A flood of requests can use up the per-minute limit and shut out real ones.
