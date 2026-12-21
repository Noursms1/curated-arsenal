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
| **mirrors** | none enumerated for these programs | in-scope URL assets read: snapchat 30, epicgames 41, airbnb 10. Probed six each: 14 answered, 4 refused or did not resolve. Distinct bodies: snapchat 4, epicgames 3, airbnb 3 | yes, and it is the only dimension that moved |
| **reverse engineering** | nothing opened: no bundle, no source map, no binary | unchanged - nothing opened | no |

### What the mirror numbers actually say

Distinct bodies are not divergences. `www.bitmoji.com` and `www.bitstrips.com` answer with the same
bytes from the same S3 origin: one application under two names, so comparing them asks nothing.
`metahuman.unrealengine.com` and `twinmotion.unrealengine.com` differ because they are different
products, not because one is missing a guard. The only real family in this sample is airbnb's
`www` / `next` / `m`, three surfaces of one application answering 679,064 / 690,610 / 691,164 bytes.

So the honest count is: **18 mirrors probed, one real family found, zero divergences inside a family
yet examined.** A divergence between two different applications is not a lead, and calling it one
would be the same error as counting matches as findings.

### Next cycle policy

**One decision, not a list.** Next cycle compares inside families only, and the only family it
compares is airbnb's `www` / `next` / `m`: same path, same headers, same body hash, on each of the
three, at one path that exists on all three. The other two programs are dropped from the mirror
half this cycle, because their first six assets are different applications and probing more of them
the same way would produce more numbers of the same kind. Epicgames comes back only when its
families are named from the asset list - `unrealengine.com` subdomains are one application family,
`sketchfab.com` another - and that grouping is written down before any request.

The definition of divergence changes with this: a divergence is a difference **inside a family**,
never a difference between families. Without that, the count measures how varied a company's product
line is.
