# Test lab

A disposable copy of the whole setup, for attacking. It needs Docker with compose, and Go.

```
lab/lab.sh up       # about 15 seconds once the images are built
lab/lab.sh down
```

| Machine | System | What it is |
| --- | --- | --- |
| `gateway` | Ubuntu 26.04 | The gateway, plus an SSH server it must never reach as a target |
| `target-a` | Ubuntu 26.04 | A server with the guard |
| `target-b` | Debian 13 | A server with the guard |
| `spare-a`, `spare-b` | Ubuntu 26.04, Debian 13 | Empty servers, to test the installer on |
| `intruder` | Debian 13 | A machine with no right to connect. It also runs an ordinary SSH server, to prove that each SSH attack works when nothing stops it |
| `access` | Debian 13 | Stands in for Cloudflare Access, and runs a hostile DNS server |

Each one runs real systemd, SSH and sudo. The network has no way out. Keys are new each time.

- `lab/lab.sh mode target-a shell` changes a target's policy mode.
- `lab/lab.sh sh target-a` opens a root shell.
- `COOPERPEAR_SRC=/path/to/checkout lab/lab.sh up` builds the guard and gateway from another checkout.

The containers are privileged, because systemd needs that. Run the lab only on a machine you can throw away.

## How it differs from a real install

- Both real installers are used. `setup-gateway.sh` then swaps in a key the attacks know, and raises two limits.
- Cloudflare is not involved. Nothing here tests Cloudflare's own settings.
- On a computer that still uses cgroup v1, systemd in the containers cannot limit processes or memory.
- Containers share the host's kernel, so kernel attacks are out of reach.
