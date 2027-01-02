# Hunt log: what was covered on each target, and where it stopped

One row per target per visit. A case file in `cases/<host>.json` (committed) holds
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

### discourse (1 in-scope asset: `try.discourse.org`; source-code asset not a host)

Policy, read before the first request: **only `try.discourse.org` may be tested**, reports against any
other URL are ineligible; no testing window and no rate limit are stated; no DoS, no spam, no social
engineering; accounts you own only. **Bounties are suspended as of 2026-02-09** while they work the
backlog, and reports are still invited - recorded here because it changes what an hour on this target
is worth, not because it changes what may be tested.

| when | host | what was asked | what answered | still unknown |
| --- | --- | --- | --- | --- |
| 01:14 21 Dec | try.discourse.org | reflected input through the search parameter `q` | **clean, application surface, 4 requests** | whether a stored payload survives in a post - needs an account, which the policy allows us to create |
| 01:14 21 Dec | try.discourse.org | SQL injection through `q`, error- and time-based | **clean, application surface, 11 requests, 0 failures** | the same, authenticated; the search backend is Postgres behind parameterised queries, so the unauthenticated answer is the expected one |
| 01:16 21 Dec | try.discourse.org | open redirect through `redirect_to` on the sign-in path | **clean, application surface, 46 payloads, no off-site Location** | whether the parameter is honoured after sign-in, which needs an account. `redirect_to` was not in the redirect parameter list at all - added, because the application's own sign-in URL uses it and a list that cannot name the application's parameter cannot ask the question |

**Where it stopped:** the unauthenticated search surface is answered. The next question needs an
account on a demo instance the policy explicitly permits, and that is a browser step, not a loop step.

| 01:56 21 Dec | www.epicgames.com | preflight only | **cannot_determine** - HTTP 403 to a plain GET, so nothing after it would prove anything | whether the site is reachable at all without a browser session; not tested further |
| 01:56 21 Dec | twinmotion.unrealengine.com | reflected input, stored input, injection, open redirect | reflected: clean, 28 requests; stored: clean, 4 requests; injection: clean on a manufactured `utm_*` URL; open redirect: clean on a manufactured `next=` URL | the three cleans marked manufactured say nothing about parameters the application actually reads - the bare host carries none |
| 01:57 21 Dec | help.sketchfab.com | reflected input, stored input, injection, open redirect | reflected: clean on the bare host and on `?query=arsenal`; injection: clean on `?query=arsenal`; open redirect: clean on `?return_to=` with 46 payloads - **after a correction, see below** | stored input: no form found, 0 requests. The bare host answers with no query parameter at all |

| 02:08 21 Dec | metahuman.unrealengine.com | injection on a manufactured `utm_*` URL | clean, 2 attempts | nothing further on the bare host, which carries no parameter |
| 02:08 21 Dec | dev.epicgames.com | reflected input, injection, stored input | reflected: clean, 1 attempt | injection: no query parameter on the bare host; stored input: the run did not finish in 90 seconds, so it is not tested, not clean |
| 02:08 21 Dec | sketchfab.com | reflected input, injection, stored input | reflected: clean; stored input: clean | injection: no query parameter on the bare host |
| 02:08 21 Dec | www.unrealengine.com, www.artstation.com | preflight only | **cannot_determine** - HTTP 403 to a plain GET | not tested further |

| 02:31 21 Dec | next.airbnb.com | reflected input, stored input, injection, open redirect | reflected: clean on the bare host; injection: clean on a manufactured `?q=` | stored input: no form found, 0 requests; open redirect: no redirect-style parameter |
| 02:34 21 Dec | one.airbnb.com, www.airbnb.com | reflected input, injection on a manufactured `?q=`, stored input on one.airbnb.com | clean on all four | open redirect not asked on these two yet; the stored-input run takes about 65 seconds here, so it is run on its own, not in a batch |
| 02:31 21 Dec | open.airbnb.com, support-api.airbnb.com | preflight only | **cannot_determine** - connection error, no answer at all | not tested; `assets.airbnb.com` answers 403 to a plain GET |

| 03:06 21 Dec | one.airbnb.com, www.airbnb.com | open redirect | **cannot_determine** on both - no redirect-style parameter to ask | the airbnb question set is exhausted on its three reachable hosts; rotation reason recorded |
| 03:06 21 Dec | spectacles.com, blog.playcanvas.com | reflected input | clean on both | snapchat is third in the ordering. Its policy forbids automated tools that generate significant traffic, so each question runs with its small payload set and nothing is batched |
| 03:06 21 Dec | kit.snapchat.com, snappublisher.snapchat.com, developer.playcanvas.com, geofilters.snapchat.com | preflight only | answered, nothing asked yet | the next pass on snapchat |

| 05:29 21 Dec | kit.snapchat.com, developer.playcanvas.com | injection re-asked with the fixed tool | **clean on both**, 2 attempts each | the superseded attempt is kept beside the new one, so the record shows the wrong verdict and the answer that replaced it |

| 05:30 21 Dec | kit.snapchat.com, snappublisher.snapchat.com, spectacles.com | open redirect | **cannot_determine** on all three - no redirect-style parameter to ask | the manufactured `?next=` angle is the next thing to try on this program |
| 05:30 21 Dec | spectacles.com, snappublisher.snapchat.com | stored input | clean on both | snapchat now has reflected, injection and stored input answered on four hosts |

| 05:30 21 Dec | socialclub.rockstargames.com, circolocorecords.com, rockstarnorth.com | reflected input, injection on a manufactured `?q=` | clean on all six | rockstargames is fourth in the ordering; `support.rockstargames.com` read-times-out from here and is cannot_determine |

| 06:03 21 Dec | www.mi.com, www.xiaomi.com, www.miui.com | reflected input, injection on a manufactured `?q=` | clean on all six | xiaomi is fifth in the ordering and had no host touched before this. Its policy asks for manual reproduction of anything an automated tool reports, which the loop already enforces: a tool verdict is a lead, never a verdict |

| 06:38 21 Dec | portswigger | **was** not tested; now tested under its own rate | its policy asks for every tool to be throttled to one request per second. The loop cannot guarantee that: several tools make their own burst of requests internally and do not honour an outside rate | a per-tool rate limit that the runner enforces is the prerequisite. Skipping is the correct action, not testing anyway |

| 06:38 21 Dec | www.base.app | reflected input, injection on a manufactured `?q=` | clean on both | coinbase is seventh in the ordering. `www.coinbase.com` and `help.coinbase.com` answer 403 to a plain GET and are cannot_determine; the CIDR and the wildcards are untested |

| 07:13 21 Dec | files | **was** not tested; now tested under a 2-per-second cap | it caps automated testing at two requests per second across all in-scope assets. The loop cannot enforce a rate inside tools that burst their own requests | same prerequisite as portswigger: a runner-enforced rate limit. Two programs now wait on it |
| 07:13 21 Dec | www.automattic.com, wordpress.com | reflected input, injection on a manufactured `?q=` | clean on all four | automattic is tenth in the ordering. `api.tumblr.com` answers 403 to a plain GET |

| 07:14 21 Dec | portswigger.net | reflected input, under a runner-enforced 1 request per second | **clean**, 28 requests, 40 seconds wall clock - the pace is visible in the duration | the rate limit is enforced at the transport now (`sitecustomize.py`), so the tools cannot outrun it. The rest of portswigger's question set is the next pass at the same pace |

| 07:15 21 Dec | www.files.com | injection on a manufactured `?q=`, at half a second between requests (its cap is two per second) | clean | `app.files.com` and the two assigned-subdomain assets need an account to exist at all, so they are cannot_determine by construction |

| 07:48 21 Dec | about.gitlab.com, docs.gitlab.com | reflected input, injection on a manufactured `?q=` | clean on all four | gitlab is thirteenth in the ordering. Its policy disqualifies reports from automated tools that were not verified, which the loop already enforces |
| 07:48 21 Dec | research.gs.com | reflected input, injection on a manufactured `?q=` | clean on both | goldmansachs caps automated scanning at 60 requests per second, far above what one question sends; the rest of its wildcards are untested |

## The pipeline, with Blackbox as the impact layer

An angle produces a **lead**. Blackbox establishes what that lead actually reaches - which
callers, which paths, what the difference touches - and the lead is then confirmed or dropped
by a manual check. Only after all three is it a finding.

| step | what produces it | what it can decide |
| --- | --- | --- |
| angle | a tool in the loop, or a question about a named file or symbol | a lead, never a finding |
| impact | Blackbox on the named file or symbol: callers, reach, the difference it makes | whether there is an impact to prove |
| manual check | one request or one read that answers the question | a finding, a clean, or cannot_determine |

A lead that dies at the impact step is recorded as **rejected for lack of impact**, which is a
different verdict from clean: clean means the check ran and found nothing, rejected-for-impact
means something fired and it reaches nothing worth reporting.

Blackbox is also the fallback when the loop stalls or an answer is ambiguous: a specific
question about a named file or symbol, then take the answer, fix, verify, and resume. It is
not a per-cycle cost and not a replacement for the rotation.

### Source in scope, and the first secret angle

Of the programs worked this night, four name a repository in their own structured scope:

| program | source assets in scope |
| --- | --- |
| gitlab | 6, including `gitlab.com/gitlab-org/gitlab`, `gitlab-runner`, `gitaly` |
| coinbase | 4, including `github.com/coinbase/cb-mpc`, `cb-mpc-go` |
| discourse | 1, `github.com/discourse/discourse` |
| automattic | 1, `Jetpack` |

`snapchat` has one source-shaped asset and it is an API documentation URL, not a repository.
The other programs worked this night name none, so no repository of theirs is in play.

First run, `coinbase/cb-mpc-go` (123 files, cloned at depth 1, the repo named in the scope), **run at 08:03 EET on 21 Dec** - committed in `13bac21`, before the 08:10 cycle began:

| lead | source | manual check | verdict |
| --- | --- | --- | --- |
| SEC-SECRET, `make-release.yml:47` | Blackbox | the line is a GitHub Actions expression, not a credential | **rejected, not a secret** |
| SEC-SECRET, `pkg/mpc/pve_advanced_test.go:405` | Blackbox | the line is an error string containing the word "secret" | **rejected, the word matched** |

The arsenal's own `api_key_leak_v5` on the same clone: **0 findings**. So on this repository
Blackbox added two leads and no finding, and both leads were the class this log already names:
a detector matching a word instead of reading what the line does. That is one repository, not
a rate - the honest statement is two leads checked, two rejected, one repository.


| 08:06 21 Dec | www.files.com | secret exposure, the loop's new fifth angle | clean - no credential-shaped value in the page or the bundles it serves, 7 requests | `target_secret_exposure` reads with `engine/secrets.py` and records provenance per value; this is the first time the rotation has run a secret detector at all |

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


| 02:01 21 Dec | `help.sketchfab.com` was recorded **vulnerable** for an open redirect through `return_to` | the answer was `302` to `https://help.sketchfab.com/en/?return_to=//example.org/` - the same host, with the payload carried in the query. The tool called it a finding because the payload appeared in the Location; it never read the Location's host. It now does, and the same 46 payloads produce 0 findings. The wrong attempt stays in the case file marked superseded with the reason. |

| 03:09 21 Dec | `developer.playcanvas.com` was recorded **vulnerable** for SQL injection in `q` | the site ignores `q`: baseline, a trailing quote, `' AND 1=1` and `' AND 1=0` all return the same 54746-byte page (sha256 `f16ff0696765`), and two identical requests are identical. The tool's own diagnostic puts both payloads 0.466 from the baseline - the page reacting to the payload text, not a database answering. A manual four-probe check is recorded as the attempt that answers the question; the tool's attempt is marked superseded. The tool's boolean branch is now **suspect**: an attempted fix did not change its behaviour and was reverted rather than shipped unproven. |

| 03:07 21 Dec | kit.snapchat.com, snappublisher.snapchat.com | reflected input | clean on both | snapchat's remaining hosts are the next pass |
| 03:08 21 Dec | spectacles.com, developer.playcanvas.com | injection on a manufactured `?q=` | spectacles: clean; developer.playcanvas.com: **clean after correction, see below** | the sql_injection tool's boolean verdict on playcanvas was wrong; the manual four-probe check is the evidence |

| 04:17 21 Dec | `kit.snapchat.com` was recorded **vulnerable** for SQL injection in `q` | the second false positive from the same branch in one night. The page ignores `q`: baseline, a trailing quote, `' AND 1=1` and `' AND 1=0` all return the same 27537-byte page (sha256 `7b137f271824`), and two identical requests are identical. The tool's attempt is marked superseded and a manual four-probe check answers the question: clean, manufactured surface. **Until the boolean branch is fixed, every boolean finding it produces is a lead, never a verdict** - it has now been wrong twice on pages that ignore the parameter, and both were caught by the same four-probe check. |

| 04:16 21 Dec | kit.snapchat.com | injection on a manufactured `?q=` | **clean after correction, see below** | the boolean branch's verdict was wrong; the manual four-probe check is the evidence |
| 04:16 21 Dec | snappublisher.snapchat.com | injection on a manufactured `?q=` | clean | snapchat's question set is answered on five of its hosts |

| 05:28 21 Dec | the SQL-injection boolean branch | instrumented, then fixed | **root cause found**: the payload answers come back through the replay transport, which caps a body at `replay.BODY_LIMIT` (20000 bytes), while the baseline came from the tool's own request uncapped (27537 bytes on both live pages). A page larger than the cap differed from itself by the missing tail on every payload. The baseline is now capped the same way; both live cases produce 0 findings, the tool's own positive control still fires, and `tests/test_sqli_body_cap.py` holds it | the branch arithmetic was never the problem, so the two earlier patches were reverted and this one is the fix |

## Cycle numbers

One line per cycle, as asked: questions closed, and capabilities that now have more than one
negative twin.

| cycle ended | questions closed this cycle | capabilities with >1 negative twin |
| --- | --- | --- |
| 01:17 21 Dec | 3 (discourse: reflected input, injection, open redirect) | 0 |
| 02:00 21 Dec | 5 (twinmotion: four questions; help.sketchfab: reflected input) | 3 (cookie_security_analyzer, http_security_header_scanner, websecscanner) |


## The order for the next pass

Read live from the HackerOne API on this pass: 65 programs, 0 whose scope could not be read. The order is payout x reachable surface x tool coverage, with all three terms in the row so it can be re-sorted by hand.

**What the payout column is.** The API has no bounty-table field (`engine/program_intel.py`, `NOT_EXPOSED`). Each figure below is an amount the policy text states, and the sentence is kept in `/tmp/program-order/<handle>.json` under `payout.samples`. A program whose policy states no amount is in the second table and is not given a number, because a gap multiplied into a ranking becomes a zero.

20 programs state a payout in their policy text and 45 do not. The extractor kept 97 amounts and refused 66 that sat in a sentence about something else (a leaderboard total, a CTF hint, a figure for another program).

### With a payout stated in the policy

| # | program | payout max | surface | coverage | product |
| --- | --- | --- | --- | --- | --- |
| 1 | epicgames | $15,000 | 69 | 60 | 62,100,000 |
| 2 | airbnb | $25,000 | 23 | 54 | 31,050,000 |
| 3 | snapchat | $15,000 | 31 | 64 | 29,760,000 |
| 4 | rockstargames | $25,000 | 8 | 60 | 12,000,000 |
| 5 | xiaomi | $3,000 | 43 | 54 | 6,966,000 |
| 6 | portswigger | $15,000 | 7 | 60 | 6,300,000 |
| 7 | grab | $5,000 | 18 | 54 | 4,860,000 |
| 8 | coinbase | $15,000 | 4 | 64 | 3,840,000 |
| 9 | files | $15,000 | 4 | 60 | 3,600,000 |
| 10 | automattic | $1,000 | 20 | 58 | 1,160,000 |
| 11 | goldmansachs | $750 | 21 | 54 | 850,500 |
| 12 | spacexsi | $500 | 21 | 60 | 630,000 |
| 13 | gitlab | $1,000 | 10 | 58 | 580,000 |
| 14 | uber | $10,000 | 1 | 54 | 540,000 |
| 15 | eternal | $500 | 19 | 54 | 513,000 |
| 16 | shopify | $500 | 17 | 58 | 493,000 |
| 17 | discourse | $2,048 | 1 | 58 | 118,784 |
| 18 | cloudflare | $250 | 7 | 58 | 101,500 |
| 19 | spotify | $100 | 15 | 64 | 96,000 |
| 20 | linkedin | $100 | 3 | 54 | 16,200 |

### No amount in the policy: ordered by reach alone

| # | program | surface | coverage | reach product | families in scope |
| --- | --- | --- | --- | --- | --- |
| 1 | remitly | 71 | 54 | 3,834 | api 2, mobile 2, web 69 |
| 2 | logitech | 57 | 60 | 3,420 | binary 9, hardware 8, mobile 10, other 1, web 57 |
| 3 | dyson | 61 | 54 | 3,294 | hardware 1, mobile 2, other 2, web 61 |
| 4 | hyatt | 54 | 60 | 3,240 | mobile 2, network 2, web 54 |
| 5 | marriott | 57 | 54 | 3,078 | mobile 1, web 57 |
| 6 | bumble | 39 | 54 | 2,106 | mobile 11, web 39 |
| 7 | elastic | 31 | 54 | 1,674 | other 3, web 31 |
| 8 | ui | 23 | 60 | 1,380 | binary 6, hardware 17, mobile 4, other 2, web 23 |
| 9 | crypto | 18 | 62 | 1,116 | api 2, mobile 2, on-chain 2, web 16 |
| 10 | valve | 16 | 58 | 928 | mobile 2, other 2, source 1, web 16 |
| 11 | crowdstrike | 17 | 54 | 918 | mobile 2, other 1, web 17 |
| 12 | early_warning | 17 | 54 | 918 | web 17 |
| 13 | pixiv | 17 | 54 | 918 | web 17 |
| 14 | superhuman | 15 | 60 | 900 | binary 2, mobile 6, other 6, web 15 |
| 15 | slack | 12 | 64 | 768 | binary 1, mobile 4, other 1, source 1, web 12 |
| 16 | clear | 14 | 54 | 756 | api 1, mobile 2, web 13 |
| 17 | wordpress | 10 | 58 | 580 | source 13, web 10 |
| 18 | chaturbate | 9 | 54 | 486 | web 9 |
| 19 | creditkarma | 9 | 54 | 486 | mobile 4, web 9 |
| 20 | greenhouse | 9 | 54 | 486 | other 3, web 9 |
| 21 | flipkart | 8 | 54 | 432 | mobile 2, web 8 |
| 22 | pingidentity | 8 | 54 | 432 | web 8 |
| 23 | acronis | 7 | 60 | 420 | binary 7, mobile 5, other 2, web 7 |
| 24 | instacart | 7 | 54 | 378 | mobile 2, other 1, web 7 |
| 25 | semrush | 7 | 54 | 378 | other 2, web 7 |
| 26 | omise | 6 | 58 | 348 | source 1, web 6 |
| 27 | databricks | 6 | 54 | 324 | other 3, web 6 |
| 28 | exness | 6 | 54 | 324 | mobile 3, other 3, web 6 |
| 29 | kiwicom | 6 | 54 | 324 | mobile 2, web 6 |
| 30 | s-pankki | 6 | 54 | 324 | mobile 2, web 6 |
| 31 | starbucks | 6 | 54 | 324 | mobile 2, other 2, web 6 |
| 32 | lyst | 5 | 54 | 270 | mobile 2, web 5 |
| 33 | ridewithvia | 5 | 54 | 270 | mobile 8, web 5 |
| 34 | roblox | 4 | 60 | 240 | binary 3, web 4 |
| 35 | bitmex | 3 | 54 | 162 | other 1, web 3 |
| 36 | flickr | 3 | 54 | 162 | mobile 2, web 3 |
| 37 | scopely | 3 | 54 | 162 | mobile 18, other 3, web 3 |
| 38 | urbancompany | 3 | 54 | 162 | mobile 4, other 5, web 3 |
| 39 | yelp | 3 | 54 | 162 | mobile 5, web 3 |
| 40 | fronthq | 2 | 60 | 120 | binary 2, mobile 2, web 2 |
| 41 | goodrx | 2 | 54 | 108 | mobile 2, web 2 |
| 42 | moneybird | 2 | 54 | 108 | mobile 2, web 2 |
| 43 | quora | 2 | 54 | 108 | mobile 2, web 2 |
| 44 | wealthsimple | 2 | 54 | 108 | mobile 4, web 2 |
| 45 | affirm | 1 | 54 | 54 | mobile 1, other 1, web 1 |

### ethereum-foundation (3 source targets, program page read live 2027-01-02 17:31 EET)

Policy: a 5x multiplier on `lean-xmss-specs`, `eth-xmss-vrf` and the EIP-8483 contracts in `sys-asm`
until 2027-01-07 23:59 UTC or official publication; submission is the Foundation's own form with a
non-refundable ETH burn and a devnet or state-test PoC. Nothing was sent and no host was scanned.

| when | target | what was asked | what answered | still unknown |
| --- | --- | --- | --- | --- |
| 17:51 2 Jan | sys-asm @ `6eedcea15470` | does the deployed bytecode deviate from EIP-8483; role separation, replay, queue order, value/length/endianness, gas, inhibitor | six files hash-match the EIP blocks; 8/8 user-path cases and all system-path checks pass; validator drain 11,057,102 gas and builder drain 8,800,525 against a 30M limit; fuzz 1,000 cases with 51 writes and 233 system calls, 0 invariant violations | verifier internals, CL consumption, real block or devnet construction, EIP-8037 accounting, and the 3 + 102 + 82 = 187 commit partition (the 3 pq commits read in full, outside the 184) |
| 17:46 2 Jan | eth-xmss-vrf @ `c19ed7f60c60` | verifier, keygen, sign, cache, VRF, bindings, concurrency, cancellation, secret wipe | pure Rust 314/314 expressible vectors and 2,500 mutations; acceptance 40 signatures over 14 pairs plus 80 controls; asm verifier vs pure Rust 2,814 XMSS + 96 VRF cases, 0 disagreements; Node FFI end-to-end with 28 controls, 306 proof and 24 header mutations, 4 races clean; b=20 tree 47/47; cancellation measured before start, mid-keygen (Err at 512 ms) and through the callback; key_seed and sk_prf wiped inside the object | b=32 (~22 h keygen), GPU, Go/Java/Nim/Zig runtime, no_std and error paths, an independent oracle for leanVRF |
| 17:36 2 Jan | lean-xmss-specs @ `71946a75b395` | is the specification's own reference consistent with the bytecode | `scripts/check.py` ok; 333/333 vectors on the Python reference and 333/333 on the real 780-byte verifier bytecode; 3,000 mutations, 0 disagreements | the 16 open audit questions in `audit/audit-scope.md` are prior knowledge and out of eligibility |

**Where it stopped:** zero candidates and zero anomalies across all three targets. The closure is
operational inside the declared limits - not an absolute closure, and not a clean bill.
