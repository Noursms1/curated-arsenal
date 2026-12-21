# Secret-detection precision: the frozen baseline

This file names one measurement as a baseline. The numbers live in
`cases/discourse-secret-precision.json`, which `scripts/secret_precision_report.py` regenerates; the
commit that froze them is `51deeeb`. Nothing here moves later without a new measured number replacing
it, and `tests/test_secret_precision_baseline.py` fails if the case file and this baseline disagree.

## What is frozen

| measure | population | accepted | refused |
| --- | --- | --- | --- |
| reported entries | the lines Blackbox's SEC-SECRET detector itself put in its ledger for `discourse/discourse` | 0 | 1,792 |
| word-match lines | every line in the flagged files containing a word meaning a credential | 0 | 7,034 |

Inputs, so the numbers can be re-derived rather than trusted: the flagged path list is committed as
`cases/discourse-flagged-paths.txt`, the repository commit is recorded in the case file
(`ac3633b9`), and the generator's docstring carries the clone-and-sparse-checkout step. The ledger
itself is not in the tree and needs a rescan; the case file says so.

## The three claims, kept apart

1. **Precision on the tested corpus is measured.** Both numbers above, against real code, with the
   refusal reason recorded for each line.
2. **Recall is unknown.** The corpus holds no live credential, so nothing was there to find.
3. **Production secret detection is unproven.** No deployment, no real secret, no provider
   validation.

Any sentence that blurs these three is wrong even if it sounds better.

## The control that keeps the zero honest

A zero can mean the funnel closed. `tests/test_secret_precision.py` requires the five hand-read false
positives to be refused and real provider shapes inside corpus-shaped lines to be accepted, so a
detector that refuses everything fails the suite.

## Approved release wording

Verbatim, from the owner, and not to be strengthened:

> Blackbox Secret Detection now rejects all previously identified false positives across the tested
> corpus while preserving recognition of validated provider-specific credential patterns. Recall
> remains unmeasured due to the absence of live credentials in the evaluation corpus.
