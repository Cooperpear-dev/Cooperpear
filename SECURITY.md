# Reporting a vulnerability

Report it privately: open the **Security** tab of this repository and choose **Report a vulnerability**. Only the maintainers see it. If you can't use GitHub, write to the email address in our [legal notice](https://cooperpear.com/legal/). Please don't open a public issue or pull request.

Say what an attacker needs, what they get and how to reproduce it. Remove real keys, hostnames and addresses first.

This is a small project. We aim to reply within a week, but can't promise a time to fix. There is no bounty. We credit you in the changelog if you want.

## What counts

Anything that gets past a limit the docs claim. For example:

- a request that passes without a valid sign-in for an allowed email
- the SSH key appearing in output, an error or a log
- doing something the guard's policy does not allow
- changing the policy, the authorised keys or the audit log from an agent's session
- an installer that accepts a program with a bad signature

The [threat model](docs/THREAT_MODEL.md) lists risks we already know about. A way to make one of them worse still counts.

Report flaws in Cloudflare, Claude, OpenSSH or the operating system to the people who make them.

## Testing

Test only on machines you own. The [lab](lab/README.md) gives you a full copy to attack.

## Versions

Only the latest release gets fixes.

## What has been checked

An automated [attack suite](attacks/README.md), fuzz tests and five scanners. The same AI that wrote the code wrote and ran the attacks. The [report](docs/SECURITY_REPORT.md) has the results and what was not tested. No independent audit has been done.
