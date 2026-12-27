# CooperPear

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="brand/logo/logo-on-dark.svg">
  <img src="brand/logo/logo.svg" alt="CooperPear logo: Cooper, a pear with a face" height="96">
</picture>

CooperPear lets AI agents such as Claude Code cloud work on your servers over SSH without giving them the SSH key. This is the version you host yourself.

> **Status: in development.** There is no release yet. We run it on our own servers, behind a real Cloudflare Tunnel, since 26 December 2026.
> No independent audit has been done. The testing so far was done by the same AI that wrote the code.

## The problem

Claude Code cloud sessions can't open SSH connections. They can use remote MCP connectors over HTTPS. CooperPear is that connector.

It has two parts:

- The **gateway** runs on its own small server. It checks who is signed in, holds the SSH key and passes on requests.
- The **guard** runs on each server you want to reach. It checks every request against a policy on that server, and refuses the rest.

```
Claude > Cloudflare Access > Cloudflare Tunnel > gateway > SSH > guard on your server
```

## What it does not protect against

Read this before you install it. The full list is in the [threat model](docs/THREAT_MODEL.md).

- **A hacked gateway can use everything your policies allow.** It can't go beyond them, because the guard enforces them on each server.
- **Approvals and the settings page don't help against a hacked gateway.** The gateway runs both, so it can skip them. Only the limit on each server holds.
- **In `shell` mode, the Linux user's permissions are the only limit.** Leave it off unless you accept that.
- **Text in your logs can try to steer Claude.** CooperPear labels server output as untrusted. That is a hint to the model, not a control.
- **Hiding secrets in output is best effort.** It will miss some. Keep files with secrets out of the policy.
- **Anthropic and Cloudflare can see your traffic.** We can't, because you run the gateway.

## Hosted version

We also run a hosted version, at [cooperpear.com](https://cooperpear.com), for people who don't want to run a gateway. It is a different deal: our service can then reach your server, up to the limit you set there. It uses the guard and much of the gateway code in this repository. Its web app and its key service are not in here.

## Modes

Each server has a limit. The guard's installer asks for it, and `sudo cooperpear-guard limit LEVEL` changes it. The gateway can't.

| Mode | Claude can |
| --- | --- |
| `read-only` (default) | See the server's status, read the logs you name and read files in the folders you name |
| `allowlist` | Also run the actions you name, such as restarting one service |
| `shell` | Also run any command as an unprivileged user |

You can also turn on the **settings page**, on its own hostname with its own sign-in. For each server, choose any level up to its limit, or turn the server off. A change applies at once.

Claude can also **ask for the access it needs**. You get an email, open the page it links to, and press Approve, Approve for 1 hour or Refuse. A yes works up to the server's limit. Going past that, or adding a folder or log, takes one command on the server, which the page gives you.

The same page handles **approvals**. Claude gives you a link before it runs an action, a command or a job. You read the exact request, and approve it once or refuse it. If you would rather let Claude get on with it, let one action run without asking, or untick **Ask me before each change** for the whole server. An action marked `-always-ask` on the server, such as a deploy, always needs a yes.

## Install

You need:

- a small server for the gateway and nothing else
- one or more servers to reach
- a domain on Cloudflare, with Zero Trust turned on

It is tested on Debian 13, Ubuntu 24.04 and Ubuntu 26.04, on x86-64, in throwaway containers.

### 1. Get the programs

<!-- Remove the next line, and the one at the top, once the first release is out. -->
There is no release yet, so this command does not work today. [Build from source](#build-from-source) instead.

On the gateway's server:

```
curl -fsSLO https://raw.githubusercontent.com/Cooperpear-dev/cooperpear/main/install.sh && sh install.sh gateway && sudo ./cooperpear-gateway install
```

`install.sh` runs without root. It downloads the program and checks its signature and checksum. If either check fails, it stops and leaves nothing behind.

The installer then asks for its settings, lists every change and waits for a yes. The gateway starts locked.

### 2. Set up Cloudflare

1. Create a tunnel that points at `http://127.0.0.1:8717`.
2. Create a self-hosted Access application for the same hostname, with one **Allow** policy for your email address.
3. Turn on Managed OAuth, with `https://claude.ai/api/mcp/auth_callback` as the only redirect address.

The settings that worked for us are in [PHASE_1.md](docs/PHASE_1.md#settings-that-worked).

For the settings page and approvals, add a second hostname and a second Access application. [GATEWAY.md](docs/GATEWAY.md#install) has the steps.

### 3. Add a server

1. On the gateway, run `sudo cooperpear-gateway server invite`. It prints one command.
2. On the server, get the guard, then run the command from step 1. It prints a second command.

   ```
   curl -fsSLO https://raw.githubusercontent.com/Cooperpear-dev/cooperpear/main/install.sh && sh install.sh guard
   ```

3. On the gateway, run that second command, with a name and address for the server.
4. Run `sudo cooperpear-gateway unlock`.

On the server, say what Claude can use. Each command shows the change and waits for a yes:

```
sudo cooperpear-guard allow -folder /srv/app -log nginx.service
sudo cooperpear-guard allow -action restart-web -title 'Restart the web server' -sudo -- /usr/bin/systemctl restart nginx.service
```

You can also edit `/etc/cooperpear/guard.json` by hand, then run `sudo cooperpear-guard apply`.

### 4. Connect Claude

Add `https://YOUR-HOSTNAME/mcp` as a custom connector in Claude's settings and sign in. Set the tools that change things to **Always ask**, unless the settings page already asks you.

## Keep it up to date

Claude and the settings page tell you when a new version is out, and give one command to run. Older versions keep working in the meantime.

```
sudo cooperpear-guard update
sudo cooperpear-gateway update
```

The first is for a server, the second for the gateway. A server can also update its guard by itself, if you turn that on. See [Updates](docs/UPDATES.md).

## Stop it

| Command | Effect |
| --- | --- |
| `sudo cooperpear-gateway heartbeat test` | Sends a test alert email, once [the heartbeat](docs/GATEWAY.md#heartbeat) is on |
| `sudo cooperpear-gateway lock` | Blocks all access through the gateway |
| `sudo cooperpear-gateway server revoke NAME` | Stops using one server |
| `sudo cooperpear-guard lock` | On a server, blocks access and stops running work |
| `sudo cooperpear-gateway uninstall` | Removes everything the installer added |
| `sudo cooperpear-guard uninstall` | The same, on a server |

Uninstall the guards before the gateway.

## Build from source

You need the Go version in [go.mod](go.mod).

```
CGO_ENABLED=0 go build -trimpath -o . ./cmd/...
```

This makes `cooperpear-gateway` and `cooperpear-guard`. Copy each to its server and carry on from the installer.

## More

- [Gateway](docs/GATEWAY.md): settings, commands and sign-in checks
- [Guard](docs/DESIGN.md): the policy, and how each limit is enforced
- [Threat model](docs/THREAT_MODEL.md)
- [Security report](docs/SECURITY_REPORT.md): what was tried, what remains and what was not tested
- [Attack suite](attacks/README.md) and [what it found](attacks/FINDINGS.md)
- [Updates](docs/UPDATES.md): notices, automatic updates and how long versions are supported
- [Checking a release by hand](docs/RELEASES.md)

## Help and reports

- Found a way past a limit? Follow [SECURITY.md](SECURITY.md). Please don't open a public issue.
- Questions, ideas and what you think of the design go in [Discussions](https://github.com/Cooperpear-dev/cooperpear/discussions).
- We can't accept outside code yet. [CONTRIBUTING.md](CONTRIBUTING.md) says why, and what helps instead.

## Licence

[AGPL 3.0](LICENSE) (`AGPL-3.0-only`). It covers the code, not the CooperPear name, logo or mascot. Those are under the [brand licence](brand/LICENSE.md).

CooperPear is not affiliated with Anthropic or Cloudflare.
