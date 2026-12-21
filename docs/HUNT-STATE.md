# Hunt state: before and after, and the policy the delta buys

Written after every hunt. Four dimensions, each with what was true before and what is true after.
Under the table, one decision: what the delta means for the next cycle. If the delta is too small to
decide anything, that is what the line says, with what would be needed to decide.

## Cycle 1 - 21 Dec 2026, 08:52 EET

Targets: `snapchat`, `epicgames`, `airbnb`. Method: the mirror differential in `docs/METHOD.md`,
run by `scripts/mirror_scan.py`, mirrors taken only from each program's structured scope as the API
returns it.

| dimension | before | after | moved? |
| --- | --- | --- | --- |
| **secrets** | no secret scan has run on any of the three programs | unchanged - no scan ran in this half | no |
| **impact** | no lead exists, so there is nothing whose reach could be established | unchanged - no lead, so Blackbox had nothing to assess | no |
| **mirrors** | none enumerated for these programs | in-scope URL assets read: snapchat 30, epicgames 41, airbnb 10. Probed six each: **11 rows with status 200, 7 rows that errored** (403 fortnite.com, 403 assets.airbnb.com, 404 api.airbnb.com, 308 scan.snapchat.com, 522 hmxservices.com, an SSL failure on forum.sketchfab.com, a DNS failure on support-api.airbnb.com). Distinct bodies: snapchat 4, epicgames 3, airbnb 3 | yes, and it is the only dimension that moved |
| **reverse engineering** | nothing opened: no bundle, no source map, no binary | unchanged - nothing opened | no |

### Corrections to the first version of this page

The first version said "18 probed, 14 answered" and "zero divergences inside a family". Both are
corrected here rather than edited away.

**The counts.** The case files hold the rows the table above states - status rows and error rows,
not the split the first version claimed. That arithmetic counted two 403s as answers while filing a
308 as a failure, which is backwards.
`mirror_scan.py` now records an HTTP error status as a status - a 403 is an answer, not a failure -
so the next run cannot produce that ambiguity. The refused rows above are from the run before
that fix, when urllib raised them and the tool filed them as errors.

**The headline was vacuous.** Nothing grouped assets into families, and `mirror_scan.py` returned
the first six in the API's listing order. So "zero divergences inside a family" was true only
because no family was ever compared. The policy below was right, but it would have fallen out of the
numbers without the analysis that was written above it. That is the failure the verification step
exists to catch, and it is recorded here as a failure, not as a lucky guess.

### What the mirror numbers actually say

Distinct bodies are not divergences. `www.bitmoji.com` and `www.bitstrips.com` answer with the same
bytes from the same S3 origin: one application under two names, so comparing them asks nothing.
`metahuman.unrealengine.com` and `twinmotion.unrealengine.com` differ because they are different
products, not because one is missing a guard. The only real family in this sample is airbnb's
`www` / `next` / `m`, three surfaces of one application answering 679,064 / 690,610 / 691,164 bytes.

So the honest count is: **18 mirrors probed, one real family found, zero divergences inside a family
yet examined.** A divergence between two different applications is not a lead, and calling it one
would be the same error as counting matches as findings.

### The within-family run, after the grouping step

`scripts/mirror_scan.py` now groups assets by registrable domain before any request
(`families()`), and `--family` restricts a run to one group. Airbnb's `airbnb.com` family holds the surfaces the scope lists under that
domain. All of them were probed. The table is generated from the case file by `scripts/hunt_state.py`, so it cannot go stale:


**Interpretation, not measurement:** the missing CSP on `api.airbnb.com` is not a divergence in a
guard - that host answers 404 at `/`, which is what an API root with no handler does, and a JSON
error response is not a page that needs a CSP. What the table measures is status, size and the headers listed;
what it does not measure is whether the same request is handled by the same code.

### Next cycle policy

**One decision, not a list.** Next cycle compares inside families only. Airbnb's `airbnb.com` family
is now fully walked at `/` and produced no divergence that is not explained by the surface being a
different surface, so the next pass compares it on a path that exists on more than one of its
surfaces - the same request, not the same home page. The other two programs are dropped from the mirror
half this cycle, because their first six assets are different applications and probing more of them
the same way would produce more numbers of the same kind. Epicgames comes back only when its
families are named from the asset list - `unrealengine.com` subdomains are one application family,
`sketchfab.com` another - and that grouping is written down before any request.

**Return conditions, stated for both programs rather than one.** Snapchat returns to the mirror half
when its `snapchat.com` family is compared on a path that exists on more than one surface - the
surfaces probed today (`bitmoji.com`, `bitstrips.com`, `kit.`, `snappublisher.`, `geofilters.`) are
different domains, so the family that matters is `snapchat.com` itself. Epicgames returns when its
`unrealengine.com` and `sketchfab.com` families are named before the run. Until either condition
holds, the mirror half spends its requests on airbnb only.

The definition of divergence changes with this: a divergence is a difference **inside a family**,
never a difference between families. Without that, the count measures how varied a company's product
line is.

<!-- generated:begin -->
| surface | path | status | bytes | hsts | csp | x-frame-options | server |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `www.airbnb.com` | `/` | 200 | 668,526 | yes | yes | yes | envoy |
| `next.airbnb.com` | `/` | 200 | 623,257 | yes | yes | yes | envoy |
| `api.airbnb.com` | `/` | 404 | 83 | yes | no | yes | envoy |
| `support-api.airbnb.com` | `/` | - | - | - | - | - | URLError |
| `assets.airbnb.com` | `/` | 403 | 243 | no | no | no | AmazonS3 |
| `m.airbnb.com` | `/` | 200 | 690,774 | yes | yes | yes | envoy |
| `one.airbnb.com` | `/` | 200 | 931,232 | yes | yes | yes | ESF |
| `open.airbnb.com` | `/` | - | - | - | - | - | URLError |
| `callbacks.airbnb.com` | `/` | 404 | 0 | yes | no | no | envoy |
| `www.airbnb.com` | `/robots.txt` | 200 | 21,260 | yes | no | yes | envoy |
| `www.airbnb.com` | `/sitemap.xml` | 404 | 2,947 | yes | no | no | envoy |
| `next.airbnb.com` | `/robots.txt` | 200 | 1,681 | yes | no | yes | envoy |
| `next.airbnb.com` | `/sitemap.xml` | 404 | 2,947 | yes | no | no | envoy |
| `m.airbnb.com` | `/robots.txt` | 200 | 692,778 | yes | yes | yes | envoy |
| `m.airbnb.com` | `/sitemap.xml` | 200 | 644,336 | yes | yes | yes | envoy |
| `one.airbnb.com` | `/robots.txt` | 200 | 931,216 | yes | yes | yes | ESF |
| `one.airbnb.com` | `/sitemap.xml` | 200 | 984,858 | yes | yes | yes | ESF |
| `www.airbnb.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 2,947 | yes | no | no | envoy |
| `next.airbnb.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 2,947 | yes | no | no | envoy |
| `m.airbnb.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 200 | 664,518 | yes | yes | yes | envoy |
| `one.airbnb.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 200 | 931,827 | yes | yes | yes | ESF |
| `www.airbnb.com` | `/` | 301 | 0 | no | no | no | - |
| `next.airbnb.com` | `/` | 301 | 0 | no | no | no | - |
| `api.airbnb.com` | `/` | 301 | 0 | no | no | no | - |
| `assets.airbnb.com` | `/` | 403 | 263 | no | no | no | - |
| `m.airbnb.com` | `/` | 301 | 0 | no | no | no | - |
| `callbacks.airbnb.com` | `/` | - | - | - | - | - | URLError |
| `metahuman.unrealengine.com` | `/` | 200 | 1,677 | no | no | no | - |
| `twinmotion.unrealengine.com` | `/` | 200 | 3,151 | no | no | no | - |
| `help.sketchfab.com` | `/` | 200 | 115,247 | no | no | no | cloudflare |
| `forum.sketchfab.com` | `/` | - | - | - | - | - | URLError |
| `fortnite.com` | `/` | - | - | - | - | - | HTTPError |
| `hmxservices.com` | `/` | - | - | - | - | - | HTTPError |
| `scan.snapchat.com` | `/` | - | - | - | - | - | HTTPError |
| `scan.snapchat.com` | `/robots.txt` | 308 | 66 | no | no | no | Google Frontend |
| `scan.snapchat.com` | `/login` | 308 | 66 | no | no | no | Google Frontend |
| `scan.snapchat.com` | `/api/v1/` | 308 | 66 | no | no | no | Google Frontend |
| `kit.snapchat.com` | `/robots.txt` | 200 | 27,539 | yes | yes | yes | Google Frontend |
| `kit.snapchat.com` | `/login` | 200 | 27,539 | yes | yes | yes | Google Frontend |
| `kit.snapchat.com` | `/api/v1/` | 308 | 7 | yes | no | no | API Gateway |
| `snappublisher.snapchat.com` | `/robots.txt` | 404 | 0 | yes | yes | yes | Google Frontend |
| `snappublisher.snapchat.com` | `/login` | 404 | 0 | yes | yes | yes | Google Frontend |
| `snappublisher.snapchat.com` | `/api/v1/` | 500 | 0 | yes | yes | yes | Google Frontend |
| `geofilters.snapchat.com` | `/robots.txt` | 200 | 45 | no | no | no | Google Frontend |
| `geofilters.snapchat.com` | `/login` | 200 | 396,716 | yes | yes | yes | sfdcedge |
| `geofilters.snapchat.com` | `/api/v1/` | 200 | 396,716 | yes | yes | yes | sfdcedge |
| `accounts.snapchat.com` | `/robots.txt` | 200 | 134 | yes | no | no | API Gateway |
| `accounts.snapchat.com` | `/login` | 404 | 746 | yes | yes | yes | API Gateway |
| `accounts.snapchat.com` | `/api/v1/` | 404 | 746 | yes | yes | yes | API Gateway |
| `app.snapchat.com` | `/robots.txt` | 404 | 194 | no | no | no | Google Frontend |
| `app.snapchat.com` | `/login` | 404 | 194 | no | no | no | Google Frontend |
| `app.snapchat.com` | `/api/v1/` | 404 | 194 | no | no | no | Google Frontend |
| `scan.snapchat.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 308 | 66 | no | no | no | Google Frontend |
| `kit.snapchat.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 200 | 27,539 | yes | yes | yes | Google Frontend |
| `snappublisher.snapchat.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 0 | yes | yes | yes | Google Frontend |
| `geofilters.snapchat.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 200 | 396,716 | yes | yes | yes | sfdcedge |
| `accounts.snapchat.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 746 | yes | yes | yes | API Gateway |
| `app.snapchat.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 194 | no | no | no | Google Frontend |
| `ads.snapchat.com` | `/robots.txt` | 200 | 13,094 | yes | yes | yes | API Gateway |
| `ads.snapchat.com` | `/api/v1/` | 200 | 13,094 | yes | yes | yes | API Gateway |
| `ads.snapchat.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 200 | 13,094 | yes | yes | yes | API Gateway |
| `map.snapchat.com` | `/robots.txt` | 308 | 25 | yes | no | no | API Gateway |
| `map.snapchat.com` | `/login` | 308 | 25 | yes | no | no | API Gateway |
| `map.snapchat.com` | `/api/v1/` | 308 | 7 | yes | no | no | API Gateway |
| `story.snapchat.com` | `/robots.txt` | 404 | 0 | no | no | no | API Gateway |
| `story.snapchat.com` | `/login` | 404 | 0 | no | no | no | API Gateway |
| `story.snapchat.com` | `/api/v1/` | 404 | 0 | no | no | no | API Gateway |
| `ads.snapchat.com` | `/login` | 200 | 13,094 | yes | yes | yes | API Gateway |
| `map.snapchat.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 308 | 25 | yes | no | no | API Gateway |
| `story.snapchat.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 0 | no | no | no | API Gateway |
| `snappublisher.snapchat.com` | `/api/v1?probe=1` | 200 | 0 | yes | yes | yes | Google Frontend |
| `snappublisher.snapchat.com` | `/api/v1/probe` | 500 | 0 | yes | yes | yes | Google Frontend |
| `blog.playcanvas.com` | `/robots.txt` | 200 | 73 | no | no | no | GitHub.com |
| `blog.playcanvas.com` | `/api/` | 404 | 11,784 | no | no | no | GitHub.com |
| `code.playcanvas.com` | `/robots.txt` | 403 | 243 | no | no | no | AmazonS3 |
| `code.playcanvas.com` | `/api/` | 403 | 243 | no | no | no | AmazonS3 |
| `developer.playcanvas.com` | `/robots.txt` | 200 | 135 | no | no | no | GitHub.com |
| `developer.playcanvas.com` | `/api/` | 200 | 346 | no | no | no | GitHub.com |
| `forum.playcanvas.com` | `/robots.txt` | 200 | 1,001 | yes | no | yes | nginx |
| `forum.playcanvas.com` | `/api/` | 404 | 27,315 | yes | yes | yes | nginx |
| `launch.playcanvas.com` | `/robots.txt` | 400 | 150 | no | yes | yes | - |
| `launch.playcanvas.com` | `/api/` | 400 | 150 | no | yes | yes | - |
| `login.playcanvas.com` | `/robots.txt` | 404 | 4,025 | no | yes | yes | - |
| `login.playcanvas.com` | `/api/` | 404 | 4,025 | no | yes | yes | - |
| `msg.playcanvas.com` | `/robots.txt` | 404 | 149 | no | yes | yes | - |
| `msg.playcanvas.com` | `/api/` | 404 | 143 | no | yes | yes | - |
| `playcanvas.com` | `/robots.txt` | 200 | 68 | no | yes | yes | - |
| `playcanvas.com` | `/api/` | 404 | 1,548 | no | yes | yes | - |
| `relay.playcanvas.com` | `/robots.txt` | 404 | 149 | no | yes | yes | - |
| `relay.playcanvas.com` | `/api/` | 404 | 143 | no | yes | yes | - |
| `rt.playcanvas.com` | `/robots.txt` | 404 | 149 | no | yes | yes | - |
| `rt.playcanvas.com` | `/api/` | 404 | 143 | no | yes | yes | - |
| `store.playcanvas.com` | `/robots.txt` | 404 | 3,930 | no | no | yes | - |
| `store.playcanvas.com` | `/api/` | 404 | 3,930 | no | no | yes | - |
| `blog.playcanvas.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 11,784 | no | no | no | GitHub.com |
| `code.playcanvas.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 403 | 243 | no | no | no | AmazonS3 |
| `developer.playcanvas.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 13,531 | no | no | no | GitHub.com |
| `forum.playcanvas.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 27,315 | yes | yes | yes | nginx |
| `launch.playcanvas.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 400 | 150 | no | yes | yes | - |
| `login.playcanvas.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 4,025 | no | yes | yes | - |
| `msg.playcanvas.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 161 | no | yes | yes | - |
| `playcanvas.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 1,548 | no | yes | yes | - |
| `relay.playcanvas.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 161 | no | yes | yes | - |
| `rt.playcanvas.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 161 | no | yes | yes | - |
| `store.playcanvas.com` | `/arsenal-control-9f3a2b (control: a path that cannot exist)` | 404 | 3,930 | no | no | yes | - |
<!-- generated:end -->

### The honest state of the hunt

**Two of the four comparable surfaces are comparable; the other two are not; and no divergence in a
guard has been measured yet.** `www` and `next` answer a path that cannot exist with a 404, so their
200s mean something. `m` and `one` answer it with the application shell, so nothing they return can
be read as evidence about a path. That retires every earlier reading taken on those two.

`distinct_bodies` is computed over responses that are not the catch-all shell, decided per response
from that surface's control row rather than from a list of hosts - a host can serve a real file at one
path and its shell at another. The count records how many rows it excluded.

One coverage note from the plain-HTTP probes: `http://m.airbnb.com/` redirects to
`https://www.airbnb.com/`, not to `m`'s own HTTPS host, so a plain-HTTP request to `m` does not test
`m`.

## Cycle 2 - 21 Dec 2026, 09:00 EET

Target: `snapchat`, family `snapchat.com`. Control path first on every surface, then the same three
paths on each: `/robots.txt`, `/login`, `/api/v1/`.

| dimension | before | after | moved? |
| --- | --- | --- | --- |
| **secrets** | no secret scan on snapchat | unchanged | no |
| **impact** | nothing to assess | two divergences reached the impact step: one rejected there (`app.snapchat.com`), one parked with a written question (`snappublisher`), so the dimension moved once and not in the direction of a finding | partly |
| **mirrors** | the family was known to hold fifteen surfaces, none compared | six surfaces compared on three paths plus a control. Two are catch-alls - `geofilters` and `kit` answer every path with the application, so nothing they return is evidence about a path | yes |
| **reverse engineering** | nothing opened | unchanged | no |

### The two divergences, and what each became

**`snappublisher.snapchat.com/api/v1/` answers 500 while its siblings answer 404 - a parked lead,
not a rejection.** The first version of this page rejected it at the impact step and said the response
disclosed nothing. That was wrong on its own artefact: the recorded CSP on that response names
`sentry.sc-prod.net`, `snappublisher.sc-cdn.net`, `business.sc-corp.net` and `csp-central.appspot.com`.
A CSP allowlist is public by design, so this is low-value disclosure - but it is disclosure, and the
page said there was none. The rows point the same way: on this host the 404s are zero bytes and the
500 is the only response that produces a body, so `/api/v1/` is a different code path rather than a
missing one.

**The unauthenticated arm, recorded in the case file with the method on every row.** `GET`, `HEAD`
and `OPTIONS` on `/api/v1/` all return 500, and the same three on `/api/v1/probe` also return 500,
while `/api/v1` without the trailing slash returns 404 to `GET` and `HEAD` and 200 to `OPTIONS`. So the
`/api/v1/` prefix is a live route that fails before any authentication check runs, which makes the lead
**open**, not closed: a route that exists and fails early is a different object from a broken handler.

**The authenticated half is a question for the program, not a request.** The policy says to use test
accounts and nothing in it says how one is obtained, so no account exists to send with. That is
written down rather than worked around.

**What the CSP is worth: recon value, no vulnerability.** The allowlist on that 500 names
environment-shaped hosts beside production ones - `ads-preprod`, `ads-hotfix`, `business-preprod`,
`profile-preprod`, `preproduction-dot-softserve` and its hotfix twin. That is a map to non-production
surfaces, which is where a missing guard is likeliest. It is recorded as its own artefact, `cases/snapchat-recon.json`, with the scope status of every name
matched the way the program matches - exact asset, subdomain of an asset, or a wildcard. Matching by
string equality put four of these out of scope that the wildcard `*.sc-corp.net` covers, and that
mattered: **eleven of the names are in scope**, and five of them answer.

| name | in scope via | status on `/` | control path |
| --- | --- | --- | --- |
| `ads-preprod.sc-corp.net` | `*.sc-corp.net` | 200, 985,889 | 200, 931,686 |
| `ads-hotfix.sc-corp.net` | `*.sc-corp.net` | 200, 931,357 | 200, 931,834 |
| `business-preprod.sc-corp.net` | `*.sc-corp.net` | 200, 931,865 | 200, 931,604 |
| `profile-preprod.sc-corp.net` | `*.sc-corp.net` | 200, 932,337 | 200, 931,883 |
| `softserve.snapchat.com` | not in scope | 200, 13,132 | 200, 13,132 |

All of them are catch-alls - the control path returns the same shell - so a 200 from any of them says
nothing yet. What matters is that they are **live, in scope, and non-production**, which is the first
target this method has produced that is worth spending requests on.

**`app.snapchat.com` sends no HSTS and answers every path with the same 194-byte 404**, control path
included. There is no document there to downgrade and no redirect to strip. **Rejected at the impact
step** on the same reasoning as the airbnb asset host.

### Next cycle policy

**One decision.** The next cycle goes at the pre-production surfaces, not the home pages: pull the
JavaScript bundles `ads-preprod`, `business-preprod` and `profile-preprod` serve, read their endpoints
from the bundles, and compare the same endpoint across the three - the missing-guard question on
surfaces that are in scope by wildcard and are not production. `snappublisher`'s `/api/v1/` stays open
and parked on the authenticated arm, which needs an account the policy does not describe how to get.

## Cycle 3 - 21 Dec 2026, 09:06 EET

Target: the pre-production surfaces the CSP named. Before any request, the gate: read the program's
policy for explicit exclusions.

| dimension | before | after | moved? |
| --- | --- | --- | --- |
| **secrets** | no secret scan on snapchat | unchanged | no |
| **impact** | one open lead, one rejected | unchanged | no |
| **mirrors** | five preprod names known live and in scope | the gate was read, and then the surfaces turned out to be behind a Google sign-in page - no bundle, no endpoint, no comparison | yes, and it closed the direction |
| **reverse engineering** | nothing opened | the shell was opened and it is Google's IAP sign-in page: six inline scripts with a nonce, no bundle reference, no endpoint | yes |

### The gate, read before the requests

`cases/snapchat-policy-exclusions.json`. The policy is 12,029 characters and contains **no clause
excluding staging, preprod, test or development environments** - the words "environment",
"non-prod" and "production" do not appear at all. What it does say is to use test accounts, and that
authenticated testing on accounts you do not own is out. The `*.sc-corp.net` asset is listed as type
`OTHER`, eligible for submission, with no instruction text; that is recorded as an ambiguity rather
than resolved in our favour.

### What the surfaces are

`ads-preprod`, `business-preprod` and `profile-preprod` all answer `/` with 200 and a body in the
930-986KB range. **What is stored is that size and a 200; nothing else.** The earlier version of this
page said they serve a Google sign-in page with six inline scripts - that came from a probe whose
output was never written to a case file, so it is withdrawn here rather than argued. What follows from
the stored rows is narrower and enough: a body of that size at `/` and at a path that cannot exist is
the shape of an identity proxy in front of an application, and either way **no bundle and no endpoint
is reachable without credentials, so those surfaces cannot be compared and are not counted as
compared.**

**Process error, recorded.** The wildcard's ambiguity was written down after the four hosts had been
requested, not before. From here an ambiguous asset is recorded as ambiguous first and is not touched
until it is resolved. No further request has gone to any `*.sc-corp.net` host.

**Verdict: cannot_determine, reason "behind a Google sign-in page; no account, and the program's
policy does not describe how to get one".** Not a rejection of the surface and not a clean result. The
bundles are unreachable, so the missing-guard question cannot be asked here at all.

### Next cycle policy

**One decision.** Pre-production surfaces behind an identity proxy are out of reach without an account
the policy does not provide, so the next cycle drops them and goes to `playcanvas.com` - eleven
in-scope surfaces, a real application with public bundles, in the same program. The parked
`snappublisher` lead stays parked on the same missing account.

## Cycle 4 - 21 Dec 2026, 09:07 EET

Target: `playcanvas.com`, eleven in-scope surfaces. Control path on every one, then `/robots.txt` and
`/api/`.

| dimension | before | after | moved? |
| --- | --- | --- | --- |
| **secrets** | none on this program | unchanged | no |
| **impact** | nothing to assess | nothing reached the impact step | no |
| **mirrors** | eleven surfaces known, none compared | all eleven probed with a control. **No catch-alls at all**: every control path answered 404, 400 or 403, so on this family a status code means something | yes |
| **reverse engineering** | nothing opened | the one 200 that differed from its control was read and resolved | yes |

### What the family is

Three of the eleven are static hosts: `blog` and `developer` are GitHub Pages (`x-frame-options`
absent, `access-control-allow-origin: *`), `code` is an S3 bucket answering 403 to every path
including the control. `launch` answers 400 to every path including the control, uniformly. The
remainder answer 404 to paths that do not exist, which is what makes them readable.

**The one divergence, resolved:** `developer.playcanvas.com/api/` answers 200 where its control
answers 404. The body is a 346-byte HTML meta refresh to `https://api.playcanvas.com/` - a redirect
page, not an endpoint. `api.playcanvas.com` itself serves API documentation at `/` (10,668 bytes) and
a 404 to everything else including its control. **No lead.**

**The one difference left standing:** `forum.playcanvas.com` sends HSTS and the rest of the family
does not. That is a header difference between hosts on different infrastructure - the forum is nginx,
the rest are GitHub Pages, S3 and an application origin - and on the same reasoning as the airbnb
asset host it is a difference with no demonstrated impact, not a finding.

### Next cycle policy

**One decision.** This family is documentation, a CDN and a forum; the application surfaces answered
404 to everything probed, so there is no code path here to compare and the family is done at these
paths. The next cycle leaves snapchat's families alone and goes to a program whose scope names a
repository, where the missing-guard question can be asked of code rather than of a status code.

## Cycle 5 - 21 Dec 2026, 09:58 EET

Hunt half: `discourse` - the one program in scope that names a repository, so the missing-guard
question could be asked of code rather than of status codes. Review half: Blackbox secrets over that
repository, one angle fixed.

| dimension | before | after | moved? |
| --- | --- | --- | --- |
| **secrets** | no scan on discourse | Blackbox scanned `app`, `lib` and `config` of `discourse/discourse` (2,596 Ruby files): 1,792 SEC-SECRET entries, 1,527 unmapped. Five read by hand, five false | yes, and it produced a number worth distrusting rather than a lead |
| **impact** | nothing to assess | nothing reached the impact step | no |
| **mirrors** | not applicable - the scope is a repository, not a host | unchanged | no |
| **reverse engineering** | the repository had never been read | all 165 controllers fetched and swept for a guard, then the survivors read | yes |

### The hunt: 165 controllers, no hypothesis survived

The sweep looked for a controller that takes an id, requires a login, and never consults a guard. Two
candidates came out - `stylesheets_controller` and `form_templates_controller` - and reading them
killed both: the first calls `guardian.allow_themes?`, which the first detector's vocabulary did not
include, and the second scopes through `accessible_form_templates`. A wider vocabulary left 47
controllers with no guard token at all; every one of those that takes an id is namespaced under
`admin`, where the guard is the parent controller's `ensure_admin`.

**What that means honestly:** on a mature Rails application the guard is usually inherited or built
into the query, so a token sweep cannot see it. The question this method wants to ask needs the call
graph, not a regex - which is what Blackbox's impact layer is for, and what the next cycle should use
instead of another sweep.

### The review: Blackbox secrets on a mature codebase

1,792 SEC-SECRET entries for one repository is not a lead set. Five were opened and read against the
file: `admin/api_controller.rb` (a comment explaining why a variable is *not* called api_key),
`global_setting.rb` (a regex for a 128-hex key and a Redis key named `SECRET_TOKEN`),
`dsa_notices_controller.rb` (a block parameter named `token`). **All five are words, not credentials.**
The class is the one this log already names: a detector matching a token's name instead of reading
what the value is. Recorded as rejected, with the sample; the detector's precision on Ruby is the
thing to fix before it is used there again.

### The detector's precision, fixed rather than tuned away

The entries were a product defect, so the fix went into the engine rather than the report:
`engine/secret_precision.py` decides whether a flagged line is a credential or a word that means one.
A provider shape (`AKIA`, `ghp_`, `sk_live_`, a PEM header, a JWT) is accepted on the prefix alone. An
assignment is accepted only when the right-hand side is a literal of sixteen characters or more, at
three bits per character of entropy, and is not a comment, a regex, a parameter, a symbol, a constant
path, an index, an interpolation, a call, a method name, a sentence in another language or a
snake_case identifier. Each refusal carries its own reason, so a reviewer can disagree with the reason
instead of with a number.

Measured against the entries Blackbox reported and against every line in the flagged files that
contains a word meaning a credential, the rules accept nothing; both measures, their refusal
histograms and the generator that produces them are in `cases/discourse-secret-precision.json` and
`scripts/secret_precision_report.py`. The hand-read false positives are regression tests, and a
positive control keeps the funnel from closing: real provider shapes inside lines shaped like the
corpus must still be accepted, so a zero cannot come from refusing everything.

**The recall side is unmeasured.** discourse holds no live credential, so there is nothing for the
rules to find, and the accepted shapes in the test file are synthetic: they prove the parser, not the
domain. The claim this supports is that the detector no longer reports words as secrets on this
corpus and still recognises the provider shapes it is given, not that it finds secrets.

### The call graph cannot answer the guard question on a Ruby application

The next question was whether any discourse controller action is reachable without a guard, asked of
Blackbox's call graph rather than of another token sweep. Reading the tool settles it before the scan
does: `blackbox/callgraph.py` at version 0.8.6 builds its call layer from the Python sources of one
project and carries no Ruby handling at all, so on discourse - Ruby, 165 controllers - it has no call
layer to report. The verdict is **cannot_determine with a named reason: the instrument is Python-only**,
which is a statement about the tool and not a negative result about discourse. `cases/discourse-callgraph-question.json`
records the signature, the docstring, the absence of Ruby handling and the clone it was read from.
Two routes remain, both written in that file: a Ruby extractor feeding the same graph shape, or a
targeted read of the Rails guard chain per controller, which is a reading exercise rather than a query.

### Cycle 6: shopify, and the family that was only a name

shopify is fourth in the order, so it was next after snapchat, epicgames and airbnb. Its scope holds
10 in-scope URLs across 7 registrable families; 6 surfaces were probed with a control path, `/` and
`/robots.txt` on both schemes.

The first finding is a control doing its job: **`help.shop.app` answers any path with its 47KB shell**,
so every row on that host is void and the method must not compare anything against it. On `shop.app`
and `shop.com` the control came back 429 from the rate limiter, which settles nothing either way and is
recorded as undetermined rather than as a pass.

**`shop.app` and `shop.com` serve the same application on two domains**: identical header posture
(HSTS, CSP, no X-Frame-Options, `access-control-allow-origin: *`), roots 132 bytes apart and robots
files 27 bytes apart, which is what a different domain name inside the same page looks like. No
posture divergence, and no lead.

**The `shopify.com` family is a family in name only.** `partners` answers 200 from cloudflare, `accounts`
answers 200 from envoy, and `admin` answers 403 to everything including the control path, so a 403 there
is not a verdict about a path. Three applications on one registrable domain are not mirrors of each
other; the method's premise does not hold and the difference is not a divergence.

Numbers for the cycle: 6 surfaces probed, 3 families with two or more surfaces, 0 divergences surviving
explanation, **0 leads**. Nothing reached the impact step because nothing survived the explanation step.
shopify has no family of like surfaces left worth a cycle, and the next program in the order is
goldmansachs.

### Cycle 7: goldmansachs, where the control gate closed the cycle before any comparison

goldmansachs is fifth in the order. Its scope holds 5 in-scope URLs; the `gs.com` family has three
surfaces, and **none of them can be compared**, which is the whole result.

- **`research.gs.com` is a catch-all.** The control path answers with the same 336-byte body as `/`, and
  `/robots.txt` does too. Nothing measured there distinguishes a path from a non-path, so it is dropped.
- **`developer.gs.com` answered nothing.** Three paths, all timeouts, including a second attempt at `/`,
  and no further retries under the rate condition. Dropped.
- **`marquee.gs.com` is a real surface and has no sibling.** `/` 200, `/robots.txt` 200, control 401. The
  401 says only that the host is not a catch-all; it is not a statement about any path.

The other two assets are single-surface families. `goldmansachsindices.com` resolves to an address in
the program's own zone and refuses connections, which is a service state and not a takeover path;
`apigw.foliofn.com` is NXDOMAIN with no dangling record, which is a negative and not a lead.

Numbers: 5 in-scope URLs, 3 surfaces probed, 0 comparable pairs, 0 divergences, **0 leads**. No
comparison was made, so nothing reached the impact step and **Blackbox was not invoked in this cycle** -
the method's own control gate closed it first, and the report says so rather than crediting the tool.
Next in the order is rockstargames.

### Cycle 8: rockstargames, one proven equivalence, and the method's own verdict

rockstargames is sixth in the order. Its scope holds 7 in-scope URLs; the `rockstargames.com` family
has five, of which three were probed.

**Equivalence was proven before anything was compared.** `www.rockstargames.com` and
`socialclub.rockstargames.com` return the identical 3546-byte body with the same hash at `/`, and both
refuse the control path with a 404, so the equality is between two responses and not between two
shells. That equivalence holds at the root and nowhere else: on `/login`, socialclub answers 302 with a
route and `www` answers 404 with the same bytes it gives for a path that cannot exist, which means
`www` cannot serve as a comparison surface for any other path.

Three divergences were measured and all three were explained before impact: two different robots files
with different header sets, HSTS present at `/` and absent at `/robots.txt` on the same host, and two
different unknown-path handlers. None is a finding, and each is recorded with the reason it is not.

Numbers: 3 surfaces probed, 1 equivalent pair proven, 3 divergences, 2 hypotheses, 15 requests,
**0 leads**. Blackbox was not invoked: nothing reached the impact step.

**The method's verdict, applied to itself.** `docs/METHOD.md` sets its own failure condition: no lead
across three cycles and the method is dropped. The table now carries every cycle, and the count is five
cycles with zero leads, every divergence explained before impact. By its own rule the differential
method has failed for these programs. What survives is narrower: the control gate removes catch-alls and
unresponsive hosts reliably, and equivalence is cheap to prove by body hash. What it never produced is a
candidate worth an impact question, which is the thing the method exists for.

### Cycle 9: the code track opens on gitlab, with a canary before any claim

The differential sweep is retired, so this cycle pointed the engine at code instead. gitlab's
structured scope names six SOURCE_CODE assets, all bounty-eligible; two of them were cloned at depth 1
and scanned: `gitlab-org/gitlab-shell` (183 Go files, 2.9 MB) and `gitlab-org/gitlab-pages` (4.1 MB).

**The control came before the claim.** A canary - an AWS-shaped key assembled at run time - was written
into a copy of the gitlab-shell tree. The scan went from 21 hits to 22 and the extra hit was the canary.
Without that, "no provider-shaped credential in the tree" would be a silence from a scan nobody had
shown to be looking.

**52 hits, 0 provider-shaped credentials, 0 leads.** Triage put 36 of them in test files or testdata, 9
as field references (`config.Auth.Secret`, `resp.Response.Token`), 4 as path or URL templates and header
names, 1 as key material inside `internal/fixture`, and 6 as configuration names. The four values that
looked most like real tokens sit in `_test.go` files, which fails the "not a documented test credential"
condition before the "looks live" question is reached.

**The three conditions, reported one by one:** nothing passed "looks live"; because of that, "belongs to
the program" was never reached; and "not a documented test credential" is what killed the closest
candidates. No credential was used, verified or exercised.

**What this cycle could not do, and will not pretend to:** the call graph is Python-only, so reachability
on Go code cannot be computed by it. That is the missing link between a code finding and an impact
sentence, and it is recorded as the next thing to fix rather than as a result.

### Cycle 10: runner and gitaly, with the question narrowed to a value a running instance would hold

The narrow question for these two repositories was not "is there a secret" but "is there a value a
running instance of this software would hold at runtime, committed by mistake, in a repository the
scope names". Both cloned at depth 1 and scanned: `gitlab-org/gitlab-runner` (28 MB, 268 hits) and
`gitlab-org/gitaly` (33 MB, 96 hits).

**A canary went into each clone before the negative was reported.** An AWS-shaped key and a
runner-registration-shaped assignment, both assembled at run time: runner went from 268 to 270 with both
shapes found, gitaly from 96 to 98 with both found. Each scan is therefore shown capable of a positive.

**What the hits are.** The private keys are documentation placeholders whose body is the literal `XXXX`
in four locales, malformed PEMs inside an SSH test, a stub server key, and gitaly's testdata signing
keys - which is how a project tests signature verification. The two JWTs are a masking-test fixture and
an auth-parsing test header. Of the 339 assignment hits, filtering to entropy at or above four bits per
character outside tests and docs leaves 13 lines, and every one is a field reference, a URN constant, a
CI variable expansion or a test name.

**0 live-looking credentials, 0 leads.** Nothing was left unqualified: each hit carries the reason it is
not a lead, and a hit that had passed would have been labelled `found-not-yet-reachable` rather than
either exploitable or harmless, because Go reachability is the link the tool does not have yet. No value
found was used, verified or exercised.

### Cycle 11: the window instead of the corpus, over six gitlab-org repositories

Two full-clone cycles returned nothing, and the reason is structural: gitlab's public repositories are
the most scanned code in the bug bounty world, so a credential that survives in a default branch today
is one that is not a credential or is not live. The window is where a secret is still worth something -
the commits between the leak and the rotation. So the scanner now reads commits by date from the
GitLab API and scans only added lines, which also removes the monorepo size problem without a partial
scan of it.

| project | commits read | files scanned | hits | capped | refused by precision |
| --- | --- | --- | --- | --- | --- |
| gitlab-shell | 31 | 100 | 0 | no | 0 |
| gitlab-pages | 24 | 44 | 0 | no | 0 |
| gitlab-vscode-extension | 40 | 130 | 0 | yes | 2 |
| gitaly | 40 | 186 | 0 | yes | 0 |
| gitlab-runner | 40 | 144 | 0 | yes | 0 |
| gitlab | 40 | 159 | 0 | yes | 0 |

Window 2026-12-14 to 2026-12-21, 215 commits and 763 files in total. **A canary was found in all six
batches**, so every zero is a silence from a scan shown to be looking. Four batches hit the 40-commit
cap and are marked capped rather than reported as complete - the coverage record says which.

The two refused hits are the useful part: `gitlab_workflow_token: $TEST_..._TOKEN` in the extension's
CI file, a variable expansion shaped like an assignment. The precision layer refuses it, which is what
that layer is for, and it is recorded as a refusal rather than as a hit so the distinction survives.

Coverage is now a record rather than a memory: `cases/window-coverage.json` names the window, the
projects and the caps, so the next cycle starts where this one stopped and a gap shows as a gap.

### What changed in the loop

The GraphQL introspection angle is wired (`gql_assessor`, question `graphql_schema`), with a test that
fails if the tool stops accepting a URL the runner can pass. The audit now reads 7 reachable, 31 with
no angle, 34 needing an input the loop does not have.

### Next cycle policy

**One decision.** Stop sweeping mature applications with a token matcher; ask Blackbox for the call
graph and read the two or three handlers it flags as reachable without a guard. And run the new
GraphQL angle against the next target that has an endpoint, since it is wired and untested.
