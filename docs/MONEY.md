# The money model

What the product sells, what a finding has to be before it can be billed, and
what a settlement record has to say. The code is `engine/entitlement.py`,
`engine/settlement.py`, `engine/platform_profile.py` and
`engine/ai_assistance.py`; the tests are `tests/test_entitlement.py`,
`tests/test_settlement.py`, `tests/test_platform_profile.py` and
`tests/test_ai_assistance.py`.

Two rules run through all of it, and they are the same rule the gate applies to
a program's policy:

- **silence is not permission.** A field the product cannot fill is a refusal,
  not a default.
- **the record is the argument.** A sentence the product prints has to be
  answerable from something it stored, or it does not print it.

## What is sold, and what is free

The subscription sells the **policy and authorisation service**: reading a
program's own rules for the target before a run, checking the target against the
program's stored scope, and keeping the record of what the run was worth. That
is the work, and it is the work somebody pays for.

The refusal stays outside it. `/refusals` has no key, no login and no account,
and `engine/entitlement.py` says so in code: the page is on the free side of the
line for every plan, including no plan at all. A test fails if that changes, so
moving it behind a subscription has to be argued with rather than edited in.

The line is read from the plan record, never from the plan's name. `pro` sounds
paid and that is not an answer, so a caller that hands over a plan id, or a plan
record without the flag, is refused rather than assumed to be on the paid layer.
`config/plans.json` carries the flag; a plan added without it is not sold.

Nothing in this build charges anybody. There is no payment processor here, so a
plan marked as a subscription is a tier the owner has decided to sell, not
evidence that a caller has paid. What the model answers is the question that has
to be settled before any of that matters: for this capability, on this plan, is
the caller entitled.

## Confirmation: when a finding is billable

Not when somebody says so, and not because the run ended without an error.

A finding is billable when two things are both true, and neither is a claim:

1. **The run's verdict is `found`.** That is `engine/verdict.py`'s word for a
   run that produced a finding carrying what produced it.
   `no_finding_in_checked_scope` is real work - the run counted what it examined,
   found nothing, and named the scope, the class of check and the time - and the
   subscription has already paid for it. It is not a finding, so there is nothing
   to settle. `not-checked` is not work at all.
2. **The finding carries the Evidence-First Finding Contract.** That is
   `engine/evidence_contract.py`: the exact input stored with its hash, a
   control that fired and names its test, the scope the run stood inside, the
   build that produced it, and confidence derived from the control rather than
   self-assessed.

Both are read from the run and the finding. `confirm` asks for the verdict
through `engine.verdict.require`, so a run recorded without one raises instead
of being treated as a run that found nothing, and it reads the finding through
the same container gate the record uses, so a row with nothing behind it is not
a finding here either.

The vocabulary is the verdict's and the contract's, not a second set of words
for the same facts. When the contract refuses, the refusal names the contract
fields that are missing, in the contract's own names.

**What this means today:** a run carries a verdict and a finding, and it does not
yet carry a contract, so `confirm` refuses every run with `no_contract`. That is
the rule working rather than the model being broken: a finding that cannot be
re-issued from the record is not billable, and the gap it names is the next
piece of work. It is also why nothing is billed from this model yet.

## Two settlement routes

Both stay inside the platform's rules instead of around them.

### `service_invoice` - a fee for work

A confirmed finding is invoiced as work done. It is not a share of a reward: the
reward is between the program and the member who reported it, and the invoice is
between the member and whoever did the work.

Requires: `ran_by`, `submits`, `tool_disclosed`, `program_collaboration`,
`mode`.

### `bounty_split` - the platform's own split

The customer adds the account as a collaborator on **their own report**, at an
agreed percentage, on a program that enables collaboration. The platform pays
the split; the reporter adds the collaborator; nothing is split retroactively.

Requires the same fields plus `ratio` and `report`:

- `ratio` is a whole percentage of the reward, 1 to 100. A fraction is refused
  rather than multiplied by a hundred, because a fraction and a percentage are
  different numbers and guessing changes what the customer pays.
- `report` is the customer's own report. Without it the percentage is attached
  to nothing.

`settlement.available(program_collaboration)` answers which routes a program's
own setting leaves open. When the setting is unknown, the split route is
**unavailable, not assumed available**; the invoice route stays open, because it
never depended on the setting.

## The record, and what refuses it

Every settlement record carries: who ran the scan, who submits, whether the tool
is disclosed in the report, whether the program enables collaboration, which
route, and the percentage where one applies, alongside the program, the run, the
finding, the verdict the finding was confirmed on, and its confidence.

A settlement missing a field its route requires is refused rather than assumed,
and so is one whose fields contradict each other:

| refusal | why |
| --- | --- |
| `finding_not_confirmed` | the confirmation is asked inside `settle`, not accepted from the caller |
| `unknown_mode` | not one of the two routes this build knows |
| `missing_field` | the record does not say who ran it, who submits, or whether the tool was disclosed |
| `submitter_is_not_runner` | the member who ran the scan submits it; work filed under someone else's name is reputation farming |
| `tool_not_disclosed` | a report built on a tool that is not named is a report about a person |
| `collaboration_unknown` | the split route is unavailable while the program's setting is not known |
| `collaboration_disabled` | the program does not enable collaboration, so there is no split to pay |
| `ratio_missing` | an unstated share is not an agreed one |
| `ratio_invalid` | not a whole percentage between 1 and 100 |
| `report_missing` | the split needs the customer's own report |
| `share_on_service_invoice` | an invoice is a fee for work, not a share of a reward |

## The platform rules this is built to

Read on 2026-12-22, and the model follows them rather than testing their edges.

- **A share of a reward is described, not forbidden.** HackerOne's Commercial
  Community Member Terms describe a member who receives compensation from a
  third party, and one who is obliged to share a reward under a contractual
  arrangement, as acting in a commercial capacity (1.1(c)). That reclassifies
  the arrangement and carries disclosure duties (2.4) rather than prohibiting
  it. The model records the arrangement so it can be disclosed, and it does not
  pretend the relationship is something else.
- **The member who ran the scan submits.** Submitting another member's work
  under one's own name is reputation farming under the Code of Conduct. So
  `submits` has to equal `ran_by`, and the tool has to be disclosed in the
  report: a human validating and submitting is the shape the platform permits
  for tooling, and the tool being named is what keeps the human in the loop
  visible.
- **The sanctioned way to share a reward is the platform's own split**, added by
  the reporter to their own report, on a collaboration-enabled program. That is
  the route `bounty_split` records; the product never takes a private cut of a
  reward it did not report.

## What this module does not do

- **It does not send anything.** There is no submit step, and
  `engine.hackerone_submit` is not imported. The customer files; the product
  records.
- **It does not price anything.** No amount, no currency, no invoice line. The
  record says which route was agreed and on what terms; what a service costs is
  the owner's decision and lives outside this model.
- **It does not enforce entitlement.** `granted` answers; no route calls it yet.
  Wiring it into the run routes would change who can run, which is a product
  decision rather than a money-model change, and it is not taken here.

## Two platforms, one subscription

The catalogue is the same on HackerOne and on Intigriti, the capabilities are
the same, and the price is the same because there is one price and the owner has
not set a second. What differs is what each platform's own terms permit. That
difference is data in `config/platform_profiles.json`, not a branch scattered
through the routes, and `engine/platform_profile.py` reads it.

The profile is a refusal dimension. Two things follow from that and both are
enforced rather than promised:

- **A profile can only ever subtract.** `platform_profile.answer` asks
  `engine.entitlement` first and returns the plan's refusal unchanged. A profile
  cannot grant a capability the plan does not have, and it cannot express a price
  at all: a key that would make it one (`price`, `charge`, `amount`, `currency`,
  `fee`, `rate_limit_per_minute` and the rest) is an error wherever it appears in
  the document, at any depth. `tests/test_platform_profile.py` asserts the
  arithmetic over every plan, every capability, every platform and every record.
- **Silence is not permission.** A capability the profile does not mention is
  `not_profiled`, which says the platform's terms are not recorded as touching
  it and the plan decides alone. A capability marked `conditional` is not granted
  until the record carries the answers its conditions name.

Every state carries the sentence it rests on, with the document, the section,
the URL and the day it was read.

### What each platform says about AI-assisted work

Both permit it. They differ in what they require, and that is the whole of the
platform dimension here.

**HackerOne** permits and encourages it, and requires a human in the loop:
"AI-assisted Research & Submission Standards", Code of Conduct, effective
10 December 2026 (https://www.hackerone.com/policies/code-of-conduct):

> HackerOne permits and encourages the responsible use of AI tools throughout the
> research workflow, including for learning, reconnaissance, vulnerability
> discovery, proof-of-concept development, and report quality improvement.

> Hackbots must not operate in a fully autonomous manner. We employ a
> "hacker-in-the-loop" model, requiring human experts to investigate, validate,
> and confirm all potential vulnerabilities before submitting to a Vulnerability
> Disclosure (VDP) or Bug Bounty Program (BBP).

So HackerOne's condition is `human_validation`. It does not require AI use to be
disclosed, and the profile does not invent that obligation.

**Intigriti** permits it conditionally, and the conditions are about the
submission: "The use of AI", Community Code of Conduct
(https://kb.intigriti.com/en/articles/5247238-community-code-of-conduct):

> If you use AI tools for a submission you must: Personally identify and verify the
> vulnerability before submitting it. All findings must be based on issues you have
> directly discovered, tested, and understood. Be open and transparent about the use
> of AI. Disclose when and how AI was used in your submission.

> Reports that appear to be unverified AI output, contain fabricated elements, or
> demonstrate a lack of technical understanding may be closed without response,
> subject to longer validation times and could lead to removal from the platform.

So Intigriti's conditions are `ai_use_recorded` and `researcher_attestation`. The
penalty is discretionary, which is why the record is the defence: `settle` refuses
a settlement on Intigriti when the run record does not answer either condition.

### The AI record lives in the run record

`engine/ai_assistance.py` builds one block and `engine/history.make_run` keeps it
in the run:

```json
{"used": true,
 "when": "2026-12-22T09:10:00Z",
 "how": "the model proposed payload variants; each was sent and read by hand",
 "validated_by": "nour",
 "attestation": {"by": "nour", "directly_discovered": true,
                 "tested": true, "understood": true}}
```

`used: false` is a statement and answers the disclosure conditions; a run with no
block at all does not, and a settlement on a platform that makes the block a
condition is refused with `ai_record_missing` rather than assumed to have used no
AI.

### Settlement on each platform

Intigriti has a reward-sharing mechanism, and it is not shaped like HackerOne's.
Changelog #33, "Collaboration makes you better"
(https://www.intigriti.com/blog/product-updates/changelog-33-collaboration-makes-you-better):

> You can choose to use natural or fractional numbers. To add a collaborator, you
> must share at least 1% of your bounty.

> N.B: You can only add researchers as collaborators if they have already access to
> the bug bounty program.

So the split route opens on both platforms, with a different rule on each, and the
rule comes from the profile rather than from the module:

| | HackerOne | Intigriti |
| --- | --- | --- |
| share is measured in | a whole percentage of the reward | a weight in the split |
| fractions | refused | allowed |
| floor | 1% | 1% |
| collaborators | no stated ceiling | nine |
| program access | required | required |

The invoice route never carries a percentage on either platform
(`share_on_service_invoice`), because an invoice is a fee for work and not a share
of a reward. A settlement on a platform this build holds no profile for is refused
with `platform_unknown` rather than handed whichever rule was documented first.

**Paying a third party out of a reward.** HackerOne's Commercial Community Member
Terms describe a member who receives compensation from a third party, or who is
obliged to share a reward under a contractual arrangement, as acting in a
commercial capacity, with the disclosure duties that follow (1.1(c), 2.4). That is
why the arrangement is recorded and disclosed instead of avoided. Intigriti's
Researcher Terms & Conditions define the bounty as awarded to the submitting
researcher and make the researcher an independent party ("not as an agent,
representative, partner or employee of the Company or Intigriti", 12.4), and they
say nothing about a researcher paying a third party out of a reward. Silent is
neither permitted nor forbidden, so the route stays recorded and unclaimed: the
record says the platform neither permits nor forbids it, and the report's contents
never travel with the invoice.

## What the profile cannot do

- **It cannot price.** No amount, no currency, no per-platform rate, and the
  document refuses to load if one appears.
- **It cannot grant.** The plan is asked first and its answer stands.
- **It cannot make a platform term out of an opinion.** A `platform_terms` basis
  with no quote and no note is a load error, and a `conditional` state with no
  sentence imposing the condition is one too.

## What a price may attach to

A price attaches to **a tool's verdict**, never to a request that happened and
never to a result nobody verified. `engine/billing.py` builds the line, and an
order is `billing.order(...)` over the lines one request produced:

- `found` and `no_finding_in_checked_scope` are billable. A clean result is work: the run
  counted what it examined and found nothing.
- `not-checked` is not billable, and a price offered for it is refused by name
  (`price_refused: not_billable`, or `billing.NotBillable` from the loud form).
  Nothing billable attaches to an unverified result.
- An order counts billable and not-checked runs separately and never adds them,
  and it has **no total** when a billable line carries no price. A total that
  silently leaves out the part nobody priced is a wrong number, not an
  incomplete one.
- Prices are whole numbers of a currency's minor unit with the currency named.
  A float price and a price with no currency are refused.

What a tool costs is **not decided here**. The caller supplies the price or
there is no price, and every response that carries a line says so. The
free-versus-paid split is still the owner's decision; this module is the
mechanism that decision will read, not the decision.

## The first verified result

`engine/first_result.py` keeps the state a rule like "payment becomes mandatory
after the first successful hunt" needs, and which did not exist: for each
caller, the day they first had a verified result, and the run that took them
over. Only `found` and `no_finding_in_checked_scope` count, a `not-checked` run is refused by
name, and only the first is kept - it is a threshold, not a tally. Nothing
enforces it yet: no payment switch is turned on, and `GET /api/admin/usage`
reports it beside the usage record.
