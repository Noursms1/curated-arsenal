# Hunt log: what was covered on each target, and where it stopped

One row per target per visit. A case file in `/tmp/arsenal-cases/<host>.json` holds
every attempt; this log is the index a person reads without opening one. A target
returned to resumes from its case file - it does not restart.

## The operating model

- **Fifty minutes on one target, then ten minutes with no request to it at all.** The
  pause is what keeps a target from blocking us and keeps one hour's results from
  bleeding into the next.
- **The policy is read before the first request**, for allowed hours, days, rate limits
  and required identification. Outside its window, the target is skipped rather than
  tested anyway.
- **Rotate for a reason**: a testing window, a block, or its questions exhausted. Never
  because a target is hard.
- **Never idle.** When one target's hour ends, the next begins.

## Programs

### superhuman (15 in-scope assets, HackerOne structured scope, read live 2026-12-20)

Policy: automation is allowed; "automated scanner output without manual validation" is
out of scope, so nothing is reported without a manual replay. **No testing window and no
rate limit are stated** - so the limit is ours: the loop's own budget per check, and the
ten-minute pause between hours.

| when | host | what was asked | what answered | still unknown |
| --- | --- | --- | --- | --- |
| 22:37 20 Dec | superhuman.com | reflected input, injection, open redirect, stored input | reflected: clean, 28 requests; injection: clean on `?promo_code=`, 7 requests | stored input - no form the policy lets us submit to; open redirect on the apex - no redirect-style parameter |
| 22:38 20 Dec | superhumanstatic.com | four JS bundles, secret-shaped matches | 4 bundles read, 10 matches, all code (`isToken=l=>`, `csrfToken=n`), entropy <= 2.0, 0 credentials | none for these four bundles |
| 22:24 20 Dec | id.superhuman.com | open redirect through its own `redirect_uri` | clean, proven, 46 bypass payloads, every answer 200, no off-site Location | whether `redirect_uri` is validated after sign-in - needs an account |
| 22:32 20 Dec | coda.io | reflected input through `docId` | clean, 4 requests, application surface | everything behind a Coda session |
| 22:32 20 Dec | www.grammarly.com | reflected input through `utm_source` | clean, 4 requests, manufactured surface | everything behind a session |
| 22:40 20 Dec | docs / mail .superhuman.com | none | both redirect to a sign-in | everything: the sign-in wall is the boundary |
| 22:55 20 Dec | settings.superhuman.com | reflected input through `organizationId` | clean, application surface | everything behind a session |
| 22:55 20 Dec | gateway.superhuman.com | reflected input through `features` | **corrected**: the first verdict was `clean`, which was wrong - every path on that host answers 404, so nothing was tested. Re-asked with the preflight in place: `cannot_determine`, "the target answered HTTP 404, so a finding-free response proves nothing" | which path on the gateway does answer, if any; its ingest endpoint is POST-only |

**Where it stopped:** the unauthenticated surface is answered. What is left needs an
account (docs.superhuman.com and mail.superhuman.com), a form the policy allows us to
submit to (stored input), or a redirect-style parameter the application actually reads
(open redirect on the apex). Those are the next questions, not a reason to leave.

## Other targets visited

| when | target | outcome |
| --- | --- | --- |
| 20:38 20 Dec | wolt.com | cannot_determine: the loop handed the reflected-input check a bare host and it recorded no request. The tool was fixed (`40d61a8`); the target was not revisited. |

| 22:57 20 Dec | the organisation's GitHub (`superhuman`) | public repositories, for credential-shaped strings | **cannot_determine**: the repository list answered 401 to an unauthenticated request, so no repository was read. The tool said "completed, 0 repositories" and now says `not_checked` with the reason | whether the org has public repositories at all - needs a GitHub token for the read, which is the user's to grant |

## Corrections

| when | what | why |
| --- | --- | --- |
| 22:58 20 Dec | `github_secret_scanner_search_org_repos_f` reported `completed` with 0 repositories | the repository list had failed with a 401, so nothing was scanned. It now reports `not_checked` with the failure in the reason; the guard only covered "every repository failed", not "the list itself failed". |
| 22:56 20 Dec | `gateway.superhuman.com` was recorded `clean` | its every path answers 404. A finding-free response from a page that does not exist is not a clean target. `scripts/investigate.py` now asks the target once before any payload and refuses the question with the status in the reason; `tests/test_hunt_preflight.py` holds it. |
