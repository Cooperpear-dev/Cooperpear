# Threat model

Last updated: 26 December 2026. The design was written first and has since been built.
What was tested, and what was not, is in [SECURITY_REPORT.md](SECURITY_REPORT.md). It ran in a lab, not behind the real Cloudflare.

No independent audit has been done.

## The short version

- The guard's policy on each target server is the main limit. It still holds if Claude, Cloudflare or the gateway is hacked.
- In `read-only` mode, the worst case is that an attacker reads everything the policy lets the guard read.
- In `allowlist` mode, add every named action, at a time the attacker picks.
- In `shell` mode, add anything the Linux user can do. There is no other limit.
- Approvals stop Claude approving its own requests. They do not stop a hacked gateway.
- The access levels on the gateway's settings page work the same way. A hacked gateway can ignore them. It can't raise the limit on the server.
- Redaction misses things. If a file holds a secret, keep it out of the policy.

## What we protect

1. The SSH private key on the gateway.
2. Control of each target server.
3. Data on each target server.
4. The policy file, the authorised keys file and the audit logs.

## Who sees the data

This is for the version you host yourself. We run no part of it. Two companies are still in the path.

| Party | What it can see |
| --- | --- |
| Anthropic | Every request Claude makes and every result it reads |
| Cloudflare | The same traffic. It ends the TLS connection before the tunnel |
| Your login provider | When you sign in |
| GitHub | The IP address of your gateway, once a day, when it looks for a new version. You can turn that off |

So there are third parties in the middle. We add nobody else.

The [hosted version](https://cooperpear.com) is different, and this document does not cover it. There we run the gateway, so our service can reach your server, up to the limit you set on it.

A hacked Cloudflare account, or Cloudflare itself, can mint valid Access tokens. The gateway would accept them.
The guard's policy still applies.

## Trust boundaries

1. Claude to Cloudflare. Crossed with an OAuth token.
2. Cloudflare to gateway. Crossed with a signed Access assertion, which the gateway checks on every request.
3. Gateway to guard. Crossed with the SSH key, from the gateway's IP address only.
4. Guard to the target's system. Crossed only as the local policy allows.

Boundary 4 is the one that must hold when the others fail.

## The eight cases

### 1. Stolen Claude account

**Attacker gets:** the connector, already signed in. They can use every tool you can.

**What limits it:** the guard's policy, rate limits, approvals on the separate Access application, and the lock command.

**What remains:** they can read everything the policy allows until you notice. Tool permissions such as **Always ask** do not help, because the attacker can answer the prompts and change the setting.

**What you do:** run the lock command, revoke the Access session, then secure the Claude account.

### 2. Hijacked session

One Claude session is under someone else's control, for example through a malicious repository it opened.

**Attacker gets:** the tools in that session. They do not get the OAuth token. Connector traffic goes through Anthropic's servers, not the session's machine.

**What limits it:** the same as case 1. Here **Always ask** does help, if you read each prompt.

**What remains:** reads that nobody has to approve. The session may also have other tools that can send what it reads elsewhere. CooperPear cannot see or stop that.

### 3. Prompt injection

Text in a log or file tells Claude to do something. Anyone who can write to your logs can try it. A web request with a crafted user agent is enough.

**What limits it:** results are labelled as untrusted, read and write tools are separate, and changes need approval unless you turn asking off for that server.

**What remains:** labels are a hint to the model. They are not a control. Assume Claude can be steered into using any tool it holds, on any server it can reach.

**Sessions started by an alert:** nobody is watching when one starts, and it reads logs that strangers may have written. Give that task the CooperPear connector and nothing else, so a steered session has nowhere else to send what it reads.

**Rule for policies:** only list an action if you would accept a stranger triggering it, or if it needs approval.

### 4. Hacked gateway

The attacker has root on the gateway.

**Attacker gets:** the SSH key, every target's address, and all traffic from then on. They can skip sign-in, approvals, the access levels on the settings page, rate limits, redaction and the gateway's audit log. They already have the right IP address, so `from=` does not stop them.

**What still holds on each target:**

| Mode | They can | They can't |
| --- | --- | --- |
| `read-only` | Read what the policy allows | Run an action or a command |
| `allowlist` | Also run any named action, without approval, even one marked `always_ask` | Run anything not named |
| `shell` | Run anything as the unprivileged user | Become root, unless the server has a local flaw |

They can hide or fake update notices. They can't start an update on a target or choose its version.

In every mode, the design must stop them changing the policy or the authorised keys, deleting target audit entries, opening a terminal or forwarding a port.

**What remains:** if the heartbeat is on, they get the token that sends its emails. If alerts can start Claude sessions, they get a token that can start that one task and send it text. It can read nothing. They can feed Claude false results. They can also use `shell` mode as a starting point for a local root exploit.

### 5. Hacked target

The attacker has root on one target.

**Attacker gets:** that server, including its policy, guard and audit log.

**What limits it:** the gateway starts every connection. The target holds no key that opens another server. Agent forwarding is off.

**What remains:** the target can lie. Its output can carry instructions that steer Claude on your other servers, as in case 3. The gateway must treat every guard reply as hostile input, with strict parsing and size limits.

### 6. Stolen Access token

**Attacker gets:** access as you until the token expires. Managed OAuth access tokens default to 15 minutes. A stolen refresh token lasts for the whole grant.

**What limits it:**

- A short access token lifetime and a 24 hour grant to start with.
- One allowed redirect address: `https://claude.ai/api/mcp/auth_callback`. Localhost, loopback and device sign-in stay off.
- A separate Access application for approvals. The two must never share an application or be joined by a Linked App Token policy.
- A Cloudflare rule that accepts `/mcp` traffic only from Anthropic's published address ranges. Phase 1 confirmed that Claude's traffic comes from them. The rule itself is untested.

**What remains:** the gateway cannot tell a stolen token from yours. The address rule is weak on its own, because anyone can add a connector to their own Claude account and its traffic comes from the same ranges.

### 7. Malicious dependency

**Attacker gets:** whatever the affected part can do. In the gateway, that is case 4. In the installer, it is root on that server. In the guard, it is the guard's user.

**What limits it:** few dependencies, pinned versions with checksums, `govulncheck` in the scans, actions pinned to commit hashes, and signed releases that the installer verifies. The guard should use the Go standard library only, unless there is a written reason.

**Our own releases:** automatic updates are off by default. With them on, a server installs a signed release without anyone looking, 3 days after it first sees it. Someone who takes over the GitHub account could use that. The program already on the server does the checking, with the script it came with. See [UPDATES.md](UPDATES.md).

**What remains:** a new malicious release that no scanner knows about. `cloudflared`, OpenSSH, sudo and the operating system are also trusted, and we do not control them.

### 8. A mistake by you

| Mistake | Protection | What remains |
| --- | --- | --- |
| Policy allows a file with secrets | A built-in deny list and redaction | Neither is complete |
| `shell` mode turned on for the wrong server | It must be turned on at the target, as root | Nothing after that |
| A changed host key accepted without checking | Never automatic. Shows old and new fingerprints | You can still say yes |
| A page or message that gives you a harmful `allow` or `install` command to paste | The server shows the program, its arguments and whether it runs as root, or the gateway's address and the limit, and waits for a yes | It works if you say yes without reading |
| An allowed script that takes orders from a file others can edit | The installer warns if the script is not owned by root | It cannot judge what a script does |
| Claude controls a browser signed in to the approval page | The limit on each server | It can approve its own requests, let actions run without asking and raise its access up to that limit |
| Asking turned off for a server, or for one action | It is on until you turn it off, one server or action at a time. The server refuses an action marked `always_ask` without an approval, whatever the gateway's settings say | Claude, or text that steers it, can use everything the level allows |
| **Allow in the chat** ticked for an action | Nothing is ticked at first. It never covers a free command or an action marked `always_ask`, and the audit log shows which way each yes was given | Any program that holds the agent's token, or a hook in a Claude Code session, can say yes for you. Treat a ticked action as one that a hijacked session can run |
| Claude, or text that steers it, asks for access with a misleading reason | The page lists the access in fixed words and marks the reason as Claude's. Asking is limited, and the level can end after an hour | You can still say yes |
| Prompts approved without reading | Each approval shows the exact request and expires | Habit |
| Locked out of a server | The installer never edits your own keys or your main SSH settings without showing the change first | Keep a second way in |

## Problems found in the first plan

The first is a limit we accept. The other five are fixed. [DESIGN.md](DESIGN.md) and [GATEWAY.md](GATEWAY.md) say how.

1. **Approvals fall with the gateway.** The gateway hosts the approval page, so a hacked gateway can approve anything. A stronger version has the guard check a passkey signature for each request. Even then, a hacked page could show you one request and have you sign another. We chose a simple button on the gateway, so approvals do not protect against a hacked gateway.
2. **Shell mode and the guard share a user.** Commands run by the guard's own Linux user could interfere with the guard and write false audit entries. So the guard logs in as `cooperpear` and runs free commands as a second user, `cooperpear-run`, through one exact sudo rule.
3. **The target audit log needs a separate owner.** An unprivileged guard cannot write a log its own user can't edit. So a small root-owned logging service accepts new entries and nothing else. A hacked guard could still add false entries, but not remove old ones.
4. **Reading logs needs a group.** Joining `adm` or `systemd-journal` lets the user read every log, not only the ones in the policy. In `shell` mode that skips the policy. So the guard reads named logs through exact sudo rules, and its users join no extra group.
5. **Long calls get cut off.** Claude Code waits 60 seconds by default for a reply to start. Cloudflare waits 125 seconds. So direct calls stop at 45 seconds, and anything longer runs as a job.
6. **Service tokens have no email.** So the gateway refuses any assertion without an allowed email, even when the signature is valid.

## Out of scope

- Attacks on Anthropic, Cloudflare or your login provider themselves
- Someone with physical or hosting panel access to your servers
- Flaws in the Linux kernel, OpenSSH, sudo or systemd
- What Claude does with data after it has read it

## Sources

Checked on 26 December 2026.

- [Cloudflare: Managed OAuth](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/managed-oauth/)
- [Cloudflare: Validate JWTs](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/)
- [Cloudflare: Connection limits](https://developers.cloudflare.com/fundamentals/reference/connection-limits/)
- [Claude: Authentication for connectors](https://claude.com/docs/connectors/building/authentication)
- [Claude: Tool permissions](https://claude.com/docs/cowork/safety)
- [Claude Code: Cloud environments](https://code.claude.com/docs/en/cloud-environments)
- [Claude Code: MCP](https://code.claude.com/docs/en/mcp)
- [Anthropic: IP addresses](https://platform.claude.com/docs/en/api/ip-addresses)
