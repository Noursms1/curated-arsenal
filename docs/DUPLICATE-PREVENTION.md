# Not spending four months on duplicates

A researcher four months in with nothing but duplicates is not unlucky. They picked
classes the program does not pay for, on assets where the class had already been worked,
and nobody told them before they started. Two of the four pieces that would have told
them are built here: **class selection** and a **duplicate check**. This document says
what each one actually knows, because the honest limit matters more than the feature.

## What the HackerOne API supports, measured rather than assumed

| question | answer |
| --- | --- |
| does the program pay a bounty | **yes** - `offers_bounties` |
| is triage active | **yes** - `triage_active` |
| which assets are in scope, and which are bounty-eligible | **yes** - `structured_scopes`, per asset |
| which classes the policy names as accepted, and which it excludes | **yes** - the program response carries the lists |
| the bounty table by severity | **no** |
| average time to first response, and to resolve | **no** |
| how many reports were received, and how many resolved | **no** |
| which classes were accepted or closed as informative, historically | **no** |
| disclosed reports on an asset | **no** |

That is the whole ground truth for both pieces, and it is eight gaps long.

## Piece 1 - class selection from the program

`engine/class_selection.py::choose_classes` returns, per program, the classes the policy
names, each labelled with its basis:

- **`policy_named_class`** - grounded. The program's own response names the class as
  accepted, and the module drops any class the same response lists as excluded. GitLab
  returns api, authentication, authorization, csrf, open redirect, rce; Epic returns
  authentication, idor, privilege escalation, rce and excludes `session`; Slack returns
  api, authentication, authorization, cross-site scripting, csrf, data exposure and
  excludes `subdomain takeover`. Those are facts about the policies.
- **`estimate`** - labelled as such, and only produced when the policy names no class
  list. The entry then carries the policy's own saturation language as
  `saturation_signal` and a `why` saying any choice here is an estimate from the policy
  text and the scope shape.

**Saturation is the weak half.** "Which classes are crowded here" cannot be computed from
the API. What the module can do is quote the policy's own words about what it receives
too much of - GitLab's running table of known prompt-injection instances that are out of
scope, Slack's non-qualifying list, Epic's "we would still love to hear from you" - and
label it a signal. A signal is not a fact and the module never returns it as one.

## Piece 2 - the duplicate check

`duplicate_check(program, asset, class)` answers in one of two ways and refuses to invent
a third:

- **`duplicate_of_our_own`, basis `fact`** - the class on that asset is already in our own
  submission ledger (`data/submissions.jsonl`). This is the one duplicate we can actually
  prevent: we never file the same class on the same asset twice.
- **`unknown_from_api`, basis `none`** - with the reason and the eight gaps. **The API
  cannot tell you whether another researcher already had this class closed on this
  asset.** There is no endpoint for it, and no amount of cleverness in this module
  changes that.

So the honest claim for piece 2 is narrow: *it prevents our own duplicates and it refuses
to pretend it knows about anyone else's.* A feature that claimed more would be the same
error as a finding asserted from a match.

## What would make piece 2 real

In the order of effort:

1. **A ledger written from the first report.** Every submission, its class, its asset, its
   outcome and the closure reason. That is what the rejection loop feeds, and it makes our
   own duplicate prevention exact rather than a hope.
2. **Disclosed reports, read from the program's public report pages** - not available
   through the API, so it would be a page read on hackerone.com, which is closed to this
   pipeline until that session state is known.
3. **Program-supplied signals** - some policies state what they receive too much of; those
   are already captured as saturation signals, and they are the cheapest real input.

## The rule both pieces follow

A grounded field says `basis: "policy_named_class"`. An estimate says
`estimate: true` and carries its reason. A question the data cannot answer returns
`unknown_from_api` with the gap named. Nothing in either piece upgrades an estimate to a
fact on the way out, because the user will read it as one.
