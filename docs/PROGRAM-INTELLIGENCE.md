# Program intelligence, from the platform's own data

Built from the HackerOne API only: the program object, its structured scopes, and
the policy text. No page loads on hackerone.com, no request to any target.

## What the API exposes, and what it does not

Exposed per program: handle, name, currency, whether it pays, whether triage is
active, submission state, when it started accepting, the signal requirement and
remaining trial reports, whether credentials are available, the structured scopes,
and the policy text.

**Not exposed, recorded as a blind spot rather than guessed:**

- `bounty_table_by_severity`
- `average_time_to_first_response`
- `average_time_to_resolve`
- `resolved_report_count`
- `received_report_count`
- `accepted_weakness_classes`
- `informative_or_out_of_scope_classes`
- `disclosed_reports`

That list is the answer to "what does this program pay for": the platform does
not tell us, so any figure here would be invented. The ranking below is a reach
score from exposed fields, not a payout estimate.

## Ranked by expected value (65 allowed programs, fetlife excluded)

| # | program | reach | pays | triage | signal req. | creds | src assets | accepted classes (from policy) | class to run |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `epicgames` | 7.0 | yes | yes | ? | no | 1 | authentication, idor, insecure direct object reference, privilege escalation | **source_review** |
| 2 | `gitlab` | 6.0 | yes | yes | ? | no | 9 | api, authentication, authorization, csrf | **source_review** |
| 3 | `spotify` | 6.0 | yes | yes | ? | no | 6 | authentication, authorization, csrf, idor | **source_review** |
| 4 | `valve` | 6.0 | yes | yes | ? | no | 1 | authentication, authorization, csrf, idor | **source_review** |
| 5 | `dyson` | 5.5 | yes | yes | ? | no | 0 | cross-site scripting, csrf, open redirect, rce | **subdomain_takeover** |
| 6 | `hyatt` | 5.5 | yes | yes | ? | no | 0 | api, authentication, business logic, cross-site scripting | **cors_misconfiguration** |
| 7 | `coinbase` | 5.25 | yes | yes | ? | no | 6 | api, data exposure, rce | **source_review** |
| 8 | `automattic` | 5.0 | yes | no | ? | no | 1 | csrf, rce, remote code execution, session | **source_review** |
| 9 | `cloudflare` | 5.0 | yes | no | ? | no | 17 | api, authentication, authorization, command injection | **source_review** |
| 10 | `discourse` | 5.0 | yes | no | ? | no | 1 | csrf, privilege escalation, rce, remote code execution | **source_review** |
| 11 | `omise` | 5.0 | yes | no | ? | no | 1 | api, authentication, cross-site scripting, csrf | **source_review** |
| 12 | `slack` | 5.0 | yes | no | ? | no | 1 | api, authentication, authorization, cross-site scripting | **source_review** |
| 13 | `snapchat` | 5.0 | yes | no | ? | no | 1 | authentication, authorization, command injection, idor | **source_review** |
| 14 | `marriott` | 4.75 | yes | yes | ? | no | 0 | open redirect, rce, xss | **subdomain_takeover** |
| 15 | `wordpress` | 4.75 | yes | no | ? | no | 14 | api, rce, remote code execution, sql injection | **source_review** |

Why the top few lead:

- **epicgames** (reach 7.0) - the program lists source-code assets and names an injection or memory class; code-level evidence is the strongest form here
- **gitlab** (reach 6.0) - the program lists source-code assets and names an injection or memory class; code-level evidence is the strongest form here
- **spotify** (reach 6.0) - the program lists source-code assets and names an injection or memory class; code-level evidence is the strongest form here
- **valve** (reach 6.0) - the program lists source-code assets and names an injection or memory class; code-level evidence is the strongest form here
- **dyson** (reach 5.5) - wildcard assets are in scope, which is where a dangling CNAME would live

## Source-code inventory (step one of the source-review path)

64 source-code assets across 14 allowed programs, from the structured scopes.

| program | asset | bounty-eligible |
| --- | --- | --- |
| `automattic` | Jetpack | no |
| `cloudflare` | https://github.com/cloudflare/agentic-inbox | no |
| `cloudflare` | https://github.com/cloudflare/boringtun | no |
| `cloudflare` | https://github.com/cloudflare/cf | no |
| `cloudflare` | https://github.com/cloudflare/cloudflare-os | no |
| `cloudflare` | https://github.com/cloudflare/computer | no |
| `cloudflare` | https://github.com/cloudflare/moq-rs | no |
| `cloudflare` | https://github.com/cloudflare/pp-browser-extension | no |
| `cloudflare` | https://github.com/cloudflare/privacy-gateway-server-go | no |
| `cloudflare` | https://github.com/cloudflare/realtimekit-web-examples  | no |
| `cloudflare` | https://github.com/cloudflare/recapn | no |
| `cloudflare` | https://github.com/cloudflare/saffron.git | no |
| `cloudflare` | https://github.com/cloudflare/security-audit-skill | no |
| `cloudflare` | https://github.com/cloudflare/templates | no |
| `cloudflare` | https://github.com/cloudflare/vibesdk | no |
| `cloudflare` | https://github.com/cloudflare/vinext | no |
| `cloudflare` | https://github.com/cloudflare/vinext-private | no |
| `cloudflare` | https://github.com/cloudflare/workerd | no |
| `coinbase` | https://github.com/base/* | no |
| `coinbase` | https://github.com/coinbase/* | no |
| `coinbase` | https://github.com/coinbase/cb-mpc | no |
| `coinbase` | https://github.com/coinbase/cb-mpc-go | no |
| `coinbase` | https://github.com/coinbase/x402 | no |
| `coinbase` | https://github.com/x402-foundation/ | no |
| `crypto` | https://github.com/crypto-com/chain-desktop-wallet | no |
| `crypto` | https://github.com/crypto-com/cro-staking | no |
| `crypto` | https://github.com/crypto-com/swap-contracts-core | no |
| `crypto` | https://github.com/crypto-com/swap-contracts-periphery | no |
| `discourse` | https://github.com/discourse/discourse | no |
| `epicgames` | https://github.com/EpicGames/UnrealTournament | no |
| `gitlab` | https://gitlab.com/gitlab-org/cli/ | no |
| `gitlab` | https://gitlab.com/gitlab-org/gitaly | no |
| `gitlab` | https://gitlab.com/gitlab-org/gitlab | no |
| `gitlab` | https://gitlab.com/gitlab-org/gitlab-pages | no |
| `gitlab` | https://gitlab.com/gitlab-org/gitlab-runner | no |
| `gitlab` | https://gitlab.com/gitlab-org/gitlab-shell | no |
| `gitlab` | https://gitlab.com/gitlab-org/gitlab-vscode-extension | no |
| `gitlab` | https://gitlab.com/gitlab-org/opstrace/opstrace | no |
| `gitlab` | https://gitlab.com/gitlab-org/opstrace/opstrace-ui | no |
| `omise` | github.com | no |
| `shopify` | https://github.com/Shopify/* | no |
| `slack` | https://github.com/slackhq/nebula | no |
| `snapchat` | https://lensstudio.snapchat.com/api/ | no |
| `spotify` | Android SDK | no |
| `spotify` | Core Backstage source code | no |
| `spotify` | Spotify SDKs | no |
| `spotify` | Web Playback SDK | no |
| `spotify` | https://github.com/backstage/backstage | no |
| `spotify` | iOS SDK | no |
| `valve` | https://github.com/valvesoftware | no |
| `wordpress` | *.trac.wordpress.org, *.svn.wordpress.org, *.git.wordpress.org | no |
| `wordpress` | BuddyPress Core | no |
| `wordpress` | Create Block Theme | no |
| `wordpress` | GlotPress | no |
| `wordpress` | Gutenberg | no |
| `wordpress` | Official WordPress plugins | no |
| `wordpress` | Other github.com/wordpress repos | no |
| `wordpress` | Playground | no |
| `wordpress` | SQLite Database Integration | no |
| `wordpress` | Secure Custom Fields | no |
| `wordpress` | WP-CLI | no |
| `wordpress` | WordPress Core | no |
| `wordpress` | bbPress Core | no |
| `wordpress` | https://github.com/wordpress-mobile/ | no |

What this inventory cannot tell us, and does not pretend to: the licence of each
repository, and whether the repository is the code that runs the target or only a
component. Neither is in the API. `bounty-eligible` is the scope flag, not a
statement that the program accepts code findings - that has to be read from the
policy text of each program before a review starts.

