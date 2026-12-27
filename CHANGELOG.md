# Changelog

Changes that matter to people who run CooperPear. Versions follow [Semantic Versioning](https://semver.org/). Before 1.0, any release can break things.

## Unreleased

Nothing has been released yet. The first release will include:

- the gateway, with sign-in checks on every request, pinned host keys, an audit log, and lock and revoke commands
- the guard, with `read-only`, `allowlist` and `shell` modes
- optional approvals: each covers one exact request, works once and expires
- approval cards in the chat, in apps that can show them, with a link to the approval page. You can also allow chosen actions on the card itself
- actions you let run without asking, one at a time, and actions that a server never runs without an approval
- an optional settings page to choose what Claude can do on each server, up to a limit set on that server
- requests for access: Claude asks for what it needs, you get an email, and you approve or refuse on a signed-in page
- an optional heartbeat that checks each server and emails you when one stops answering or a service in its policy or its website stops. It can also start a Claude Code session to look into it
- update notices in Claude and on the settings page, one command to update, and automatic updates for the guard that are off until you turn them on
- the guard's user ignores any SSH certificate authority that the server trusts for everyone
- installers for both that show each change first, and uninstallers
