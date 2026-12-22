# The money model

What the product sells, what a finding has to be before it can be billed, and
what a settlement record has to say. The code is `engine/entitlement.py` and
`engine/settlement.py`; the tests are `tests/test_entitlement.py` and
`tests/test_settlement.py`.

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
   run that produced a finding carrying what produced it. `clean-checked` is
   real work - the run counted what it examined and found nothing - and the
   subscription has already paid for it. It is not a finding, so there is
   nothing to settle. `not-checked` is not work at all.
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
