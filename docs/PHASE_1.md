# Phase 1: the login works

Tested on 26 December 2026 with a throwaway Worker that had one `ping` tool. The Worker sat behind Cloudflare Access with Managed OAuth. Claude signed in and called it from a Claude Code cloud session.

## Results

| Check | Result |
| --- | --- |
| Add it as a custom connector and sign in | Works |
| Call `ping` from a Claude Code cloud session | Works. The Worker saw the right email |
| Call again 19 minutes after the first call | Works with no new sign-in. The access token lasts 15 minutes |
| **Always ask** in a cloud session | Works. A person confirmed the prompt appeared before the call ran |
| Request with no login, or a made-up token | Access answers `401` with its OAuth details. It never reaches the Worker |
| Browser with no login | Access redirects to its login page |
| Protocol version Claude used | The current one, not the legacy one |
| Source address | Inside the ranges Anthropic publishes |

Before deployment, 30 local tests covered the token checks, including forged, expired and wrong-audience tokens and tokens with no email. All passed.

## Not tested

- Sign-in with an email outside the policy
- A Cloudflare rule that blocks other addresses. We only saw that Claude's address is in the published ranges
- What happens when the 24 hour grant ends

Test all three on the real install in Phase 4.

## Settings that worked

Use these for the gateway's Access application.

| Setting | Value |
| --- | --- |
| Application type | Self-hosted, whole hostname, no path |
| Policy | One **Allow** policy with one email address |
| Managed OAuth | On, with dynamic client registration |
| Allowed redirect URIs | `https://claude.ai/api/mcp/auth_callback` |
| Localhost and loopback clients | Off |
| Device authorisation | Off |
| Access token lifetime | 15 minutes |
| Grant session duration | 24 hours |

Sign-in used Cloudflare's emailed one-time code.

## Removed

The Worker, its Access application and `spikes/access-ping` are deleted. The code is in the git history at `aa2226a`.
