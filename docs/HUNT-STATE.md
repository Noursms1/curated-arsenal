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
domain. All of them were probed at `/`:

| surface | status | bytes | hsts | csp | x-frame-options |
| --- | --- | --- | --- | --- | --- |
| `www.airbnb.com` | 200 | 675,125 | yes | yes | yes |
| `next.airbnb.com` | 200 | 667,873 | yes | yes | yes |
| `api.airbnb.com` | 404 | 83 | yes | **no** | yes |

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
