# Updates

You decide when each server is updated. CooperPear tells you when there is something to update, and older versions keep working in the meantime.

No independent audit has been done. No release has been published yet, so none of this has run against a real one.

## How you find out

Once a day the gateway asks GitHub for a small file that names the newest version. It compares that with itself and with the version each guard gives.

- **In Claude:** a notice comes with the list of servers, a server's status, and any action, command or job on that server. Claude is told to pass it on once, with the command to run.
- **On the settings page:** the same notice sits at the top for the gateway, and beside each server.

| Notice | Meaning |
| --- | --- |
| Update available | A newer version is out. Yours still works |
| Too old to be supported | It may still work, but we no longer test it. Some tools may fail |
| SECURITY | Your version has a known security hole. Update now |
| No version number | A test build, or one from before the first release |

A notice never blocks anything. If a hole were a reason to cut you off, you could lose the access you need to fix it.

The request to GitHub is the same for everyone. It holds no name, address of a server or version. GitHub sees your gateway's IP address. To turn it off, set `"check_for_updates": false` in the gateway's settings. Guards are then only compared with your gateway.

## Update a server

On the server the notice names:

```
sudo cooperpear-guard update
```

On the gateway:

```
sudo cooperpear-gateway update
```

It downloads the latest release and checks its signature with [cosign](https://github.com/sigstore/cosign). It makes sure the new program accepts your settings. Then it lists each change and waits for a yes. It never goes back to an older version. Your settings, limit, keys and logs stay.

The order does not matter. A new guard works with an older gateway, and the other way round.

If `update` is not a command there, the program is older than this feature. Get the new one with `install.sh` as you did the first time, and run its `install`.

## Automatic updates

They are off. To turn them on for one server:

```
sudo cooperpear-guard auto-update on
```

- The server looks for a release once a day, at a random time.
- It waits until it has known about a release for 3 days, so a bad one can be withdrawn first. This holds for security fixes too. If a notice says SECURITY, run `update` yourself.
- It then does what `update` does, without asking. If the install fails, it puts the old version back.
- `journalctl -u cooperpear-update` shows what it did.

`sudo cooperpear-guard auto-update off` turns them off.

The gateway holds the keys to your servers, so it has no automatic updates. Update it by hand.

### What automatic updates risk

You trust our release process without looking first. Someone who takes over our GitHub account could sign a bad release. The 3 days give people time to notice, but they are not a guarantee.

Nobody can push an update to your server. Not us, not the gateway and not Claude. The guard has no request that starts an update, picks a version or changes this setting. Only root on that server can.

## How long a version is supported

- A guard or gateway keeps working for at least 12 months after the version that replaced it came out.
- `test/compat/supported.txt` lists the versions we support. `test/compat/run.sh` runs each one with the current code, in both directions, before every release. A commit that isn't in the repo's history is skipped, and the output says so. A missing tag is fetched from the public repo, and is a failure if it isn't there.
- A version leaves the list early only if keeping it would leave a security hole open. The changelog will say so.

Before 1.0 we may have to break this. The changelog will say so if we do.

## How to change what they say to each other

Both sides refuse fields they do not know. That is deliberate, because each treats the other as hostile. It also means a new field breaks every older version. So:

1. Protocol version 1 never changes. `TestVersion1IsFrozen` fails if it does.
2. New fields, operations or error codes go in a new protocol version. The guard keeps answering older versions exactly as before, and answers in the version it was asked in.
3. The gateway asks for `info` in version 1 first. That gives the guard's version number, and so the newest protocol it knows. The gateway uses the older of that and its own.
4. A tool that an old guard can't do says so, and says to update.
5. `OldestGuard` in `internal/gateway/updates` matches the first line of `supported.txt`. Move both together.
6. New fields in `versions.json` are safe. Older gateways ignore them. Never remove or rename one.

## Why it works this way

We looked at similar tools in December 2026.

| Tool | Updates | Older versions |
| --- | --- | --- |
| [Tailscale](https://tailscale.com/docs/features/client/update) | On by default for new networks, usually about a week after a release. The console marks normal and security updates differently | Not looked up |
| [Teleport](https://goteleport.com/docs/upgrading/agent-managed-updates/) | Each server fetches its own. On in their cloud, and set up by you if you host it | [One major version behind](https://goteleport.com/docs/reference/architecture/agent-update-management/) |
| [cloudflared](https://developers.cloudflare.com/tunnel/downloads/) | A command, or your package manager | One year |
| [GitHub runners](https://github.blog/changelog/2022-02-01-github-actions-self-hosted-runners-can-now-disable-automatic-updates) | On by default. You can turn them off | 30 days, as announced in 2022 |

Having each server fetch its own update is normal. Most turn it on by default. We leave it off because the guard limits what we and the gateway can do on your server. Changing it should be your choice.
