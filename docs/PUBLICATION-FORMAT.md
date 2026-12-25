# Publication format: three numbers and a median, and a receipt-refusal rate

This document declares what a published number must contain and how each part is computed. It
declares the shape only. No plan has been generated against it, nothing has been measured under
it, and the code that would fill it does not exist yet: the plan schema, the report template and
the issuance refusal are named at the end as the work that follows this document, not as work
this document claims.

Ruled at 12:14 on 25 Dec: the first version carries C-1 and C-2 together, the report prints the
per-claim detail beside the aggregate, and a claim refused at issuance is counted in a
receipt-refusal rate that sits outside accuracy and outside the median.

## The finding this format exists for

`docs/BENCHMARK.md` today reports precision and recall on the tool controls. Its published rows
are `detection, every positive run 90.5% (21)`, `conditional recall 90.5% (19 true positives of
the 21 positives that ran)`, `false positive rate 0.0% (14 of 17, 3 excluded)`, and a
`cannot_determine` count of 4 in the baseline table.

A control number is not a claim number. A reader who takes 90.5% as a statement about verdicts is
reading a statement about controls: the controls measure whether a tool's output carries the
evidence its own fixture asks for, and nothing in that table measures whether a claim reached
`supported`, `unsupported` or `cannot_determine`. The verdict model lives in
`engine/proof_pack.py`, is computed from the link chain and is never declared, and no published
number has ever been computed from it.

So there are two facts to keep apart, and the document keeps them apart in the same sentence
rather than in a footnote:

- the control measurement exists, is published, and says what the controls did;
- the claim measurement does not exist yet, and until it does there is no resolution rate, no
  accuracy, no median verdict time and no receipt-refusal rate for this product.

## Scope of the first version: C-1 and C-2 together

The first version measures **C-1 and C-2 together**, not C-2 alone. Both are defined in
`docs/PROOF-PACK.md` against the synthetic case in `cases/proof-pack-sample/`, and the plan
carries them with the verdict each is built to produce:

| claim | what it says | expected verdict |
| --- | --- | --- |
| C-1 | any app can start the exported share activity and it answers with a token | `supported` |
| C-2 | the token is the signed-in user's session token, so any app can take over an account | `unsupported` |

The reason for measuring both is the reason this format exists: one claim alone cannot show
whether the product distinguishes a supported proposition from an unsupported one, and a
single-claim number is a headline that keeps being quoted after it has been superseded.

C-3 (`the app leaks session tokens, screenshot attached`) is the excluded claim in this version,
and it is excluded for a named missing link, not for a class of reason. The pack's own record says
it: `cases/proof-pack-sample/out/proof-pack.json` carries the verdict "the claim cannot be
determined: L8 is missing (no raw intent, no build hash and no version are attached to the
screenshot, so nothing ties the screen to this build or to a run Arsenal can repeat)", and
`proof-pack.md` lists L8 against C-3 in its gaps table with the customer as the only party who can
settle it.

**The caller bundle does not move C-3.** What would settle it is the raw intent and the device log
from the run that produced the screenshot, with the APK hash and the version - supplied with the
screenshot. So the excluded claim stays excluded whatever happens to the caller work, and the
first version's scope does not grow the moment the caller bundle lands. C-1 is the claim whose
evidence the caller record speaks to, and that is the reason to measure C-1 and C-2 together
rather than C-2 alone.

Per claim, in the plan's exclusion list:

| claim | in scope | missing link | what would settle it | who |
| --- | --- | --- | --- | --- |
| C-1 | yes | - | - | - |
| C-2 | yes | - | - | - |
| C-3 | no | L8: no raw intent, no build hash and no version tied to the screenshot | the raw intent and the device log from the run that produced it, with the APK hash and the version | customer |

The first version is measured **after the caller bundle lands** on the tree it measures. If the
caller work's CI is red when it is time to measure, the decision about what to measure is
reviewed; the weaker single-claim number is not published by default.

## The four numbers

Three of them are published together or not at all. The fourth is published with them always.

| field | what it is | computed from | printed beside it |
| --- | --- | --- | --- |
| `resolution_rate` | the share of claims in scope that reached a verdict at all | `count(claims with verdict in {supported, unsupported, cannot_determine}) / count(claims in scope)` | numerator, denominator, `claim_set_hash` |
| `accuracy` | the share of verdicts that match the expected verdict of the case | `count(verdict == expected_verdict) / count(claims with a verdict)` | numerator, denominator, `claim_set_hash` |
| `median_verdict_time_s` | the median time from a complete package being received to the pack being issued | the per-claim deltas `issued_at - received_at`, sorted; the middle value, and for an even count the mean of the two middle values | the count of deltas the median was computed over, the minimum and the maximum |
| `receipt_refusal_rate` | the share of claims received that were refused at issuance and produced no pack | `count(claims refused at issuance) / count(claims received)` | numerator, denominator, and the split by cause: claim-side, and ours |

Neither of the first two may be published without the other, and neither may be published without
the median. Accuracy alone hides `cannot_determine`, and a resolution rate alone rewards
recklessness. A median with no spread hides the single claim that took a week.

The receipt-refusal rate is a fourth number rather than a footnote because a refusal is a
receipt-side fact, not a verdict: it must not enter accuracy, and it must not enter the median.
It is printed even when it is zero, and it is always printed with its own denominator - the
claims received - which is a different count from the claims in scope.

Every one of the four is computed from rows and printed with its rows. A number without its
numerator and denominator is not published, and a median without its count, minimum and maximum
is not published.

## The report prints the per-claim detail beside the aggregate

The report carries one row per claim next to the four aggregates: `claim_id`, expected verdict,
computed verdict, `received_at`, `issued_at`, the delta in seconds, and for a refused claim the
refusal code and which side the missing stamp belonged to.

A weak C-1 does not hide behind a strong C-2, and an aggregate does not hide a single claim that
carried the median. The aggregate is the summary of those rows, not a substitute for them.

## Denominators

- **Resolution denominator**: the claims in scope for this version - C-1 and C-2 - hashed into
  the plan as `claim_set_hash`, so the denominator is a named list and not a count of whatever
  ran.
- **Accuracy denominator**: the claims that reached a verdict. It is always less than or equal to
  the resolution denominator, and when the two are equal the resolution rate is 100% and says so.
- **Receipt denominator**: the claims received, which includes the claims refused at issuance.
  This is the only denominator the receipt-refusal rate uses, and a refused claim enters no other
  denominator.

All three counts are printed. A claim in scope that reached no verdict lowers the resolution rate
and leaves the accuracy denominator alone; that is the whole point of printing both.

## Exclusion rule for this version

A claim whose `cannot_determine` would be caused by a caller bundle that was never recorded is
**out of scope** for this version. It enters neither the resolution denominator nor the accuracy
denominator.

It is not excluded silently and not excluded after the fact: the plan carries the list by
`claim_id`, with the reason against each entry, and that list is part of what the plan hash
covers. A claim that is excluded and then measured anyway is a deviation, not a bonus.

The rule he set at 11:33 still stands for the case it was written for: a `cannot_determine` caused
by a caller bundle that was never recorded is a refusal that should have happened before the pack
was opened, and a customer does not pay for a pack whose result is known from the moment of
receipt. **No claim in this sample is excluded on that ground.** C-3 is excluded for L8, which the
caller bundle does not fill, and it enters both denominators only in a plan version whose evidence
includes what L8 needs - which is a new plan and a new approval.

## Timing source, and what happens when a stamp is absent

| stamp | where it comes from | written when |
| --- | --- | --- |
| `received_at` | `engine.proof_pack.intake_record(..., received_at=...)` | once, at intake, from the clock at receipt |
| `issued_at` | the pack's `generated_at` | once, when the pack is rendered |

When either stamp is absent the claim is **refused at issuance**. No pack is produced for it. The
refusal is recorded with its own code - `claim_time_unrecorded`, naming the claim and which stamp
is missing - and counted in the receipt-refusal rate, with its cause:

- **claim-side**: the claim arrived without something the receipt needed. It is a refusal of that
  claim, and it is not a defect in the product.
- **ours**: the stamp is missing because of our side. It counts as our defect, and it still
  produces no pack. A refusal that is our fault is not converted into a verdict, a warning or a
  pack with a gap in it.

This is the stricter of the two options, and deliberately: a median over whichever claims
happened to carry a timestamp is the same defect as an accuracy over whichever claims happened to
reach a verdict. The pack is sold as a complete case, and a case with an unrecorded timestamp is
not complete.

Change from the previous draft of this document, stated so it is not mistaken for a wording fix:
the earlier draft made a missing stamp a stop condition that halted the run. The ruling at 12:14
makes it a per-claim refusal, recorded and counted in the receipt-refusal rate, with the run
continuing to the claims it can issue. A refusal is a fact about one receipt, and the rate is how
the format carries it.

## Claim sample schema

Each sample in a claim plan is one claim. The plan declares what the case is built to be; it never
declares what the verdict is.

| field | type | meaning |
| --- | --- | --- |
| `claim_id` | string, unique in the plan | stable identifier for the case |
| `expected_verdict` | one of `supported`, `unsupported`, `cannot_determine` | the verdict the case is built to produce |
| `expectation_basis` | string | the link chain that makes that the expected verdict, named rather than asserted |
| `in_scope` | boolean | false only for an entry in the exclusion list |
| `exclusion_reason` | string or null | present exactly when `in_scope` is false |
| `received_at` | RFC 3339 | intake stamp, from the run |
| `issued_at` | RFC 3339 | pack stamp, from the run, absent when the claim was refused |
| `refusal_code` | string or null | present exactly when the claim was refused at issuance |
| `refusal_side` | `claim` or `ours`, or null | which side the missing stamp belonged to |
| `verdict` | computed, never declared | `supported`, `unsupported` or `cannot_determine`, from the link chain |

A plan that carries a `verdict` for a sample is refused, for the same reason `claim()` refuses a
declared verdict: a verdict is computed from the links, and a document that declares one is
asserting the thing it is supposed to measure.

## What is not in this version

- No control number in the same table. The controls stay in `docs/BENCHMARK.md`, under a heading
  that says what they are, and they are not a verdict statement.
- No per-tool breakdown presented as a verdict rate.
- No claim in the exclusion list in either the resolution or the accuracy denominator.
- No exclusion by class: every excluded claim names the link it is missing, the evidence that would
  settle it, and who supplies it. A claim excluded for a reason the tree does not support is the
  defect this format exists to prevent.
- No receipt-refusal cause left unstated: every refusal is claim-side or ours, and an unstated
  cause is not published.

## What has to change in code before a run can fill this

Named here so the document does not read as a description of something that exists:

1. the plan schema and its validator: claim samples, the four fields, the exclusion list,
   `claim_set_hash`, and the refusal fields;
2. the report template in `scripts/benchmark.py`, so that a regenerated `docs/BENCHMARK.md` carries
   the control-versus-claim sentence itself, the four aggregates and the per-claim rows, and the
   sentence cannot be lost by re-running the benchmark;
3. the issuance refusal `claim_time_unrecorded` with its side, a per-claim record, and a test that
   a claim missing either stamp produces no pack and is counted in the receipt-refusal rate;
4. the median computed from the recorded deltas, with the count, minimum and maximum printed beside
   it;
5. the receipt-refusal rate computed from its own denominator, with the cause split.

Until all five exist, this document is a declaration of intent, and no number under it may be
published.
