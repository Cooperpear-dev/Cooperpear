# Contributing

**We can't accept outside code yet.** That includes small fixes. We want to keep the option of offering CooperPear under other licences too, and that needs an agreement with everyone who contributes. There is no agreement yet. We will say here when there is.

You can still fork it under the [AGPL](LICENSE). A changed version needs its own name and logo, as the [brand licence](brand/LICENSE.md) says.

## What helps now

- **Bug reports.** Use the issue form. Remove hostnames, IP addresses, emails and keys first.
- **Install reports.** Tell us what happened on your system, above all where the README was not enough.
- **Attack ideas.** Describe an attack that `attacks/` does not try. If it works, report it privately, as [SECURITY.md](SECURITY.md) explains.
- **Questions and ideas.** Use Discussions.

Please describe a fix in words and don't paste a patch, so nobody has to ask who owns it.

## Running the tests

```
scripts/test.sh full                    # everything below, as root
go vet ./... && go test -race ./...     # as root, in a container
test/guard-ssh/run.sh                   # the guard over real SSH. Needs Docker
TEST=gateway test/guard-ssh/run.sh      # the gateway's installer. Needs Docker
test/release/run.sh                     # the release build and install.sh
lab/lab.sh up && (cd attacks && go run ./cmd/attack)
scans/scan.sh
```

The lab runs privileged containers, and the unit tests of `shell` mode need root. Use a machine you can throw away.

Everyone taking part follows the [code of conduct](CODE_OF_CONDUCT.md).
