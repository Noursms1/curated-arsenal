---
name: refusal-attribution
question: does every refusal a run records name which party refused, the program's scope or the application's own guard, or is there one sentence that covers both
answered_by: engine
---

# Which party a refusal names

## The question

A run refuses for reasons that belong to different parties: the program's scope
says a host is out of bounds, the application's own guard refuses a connection
it cannot authorise, and the run's target list decides what was authorised at
all. Does each refusal sentence say which of the three refused, or does one
sentence cover all of them?

## The answer

Most sentences name no party. On this tree there are 1,354 refusal sentences
(1,190 distinct): 148 name a party in their own words, and 1,206 name none.
21 are attributed by the module that emits them, and 62 are emitted from more
than one module, so the same sentence covers more than one emitter. The
application's guard is the exception rather than the rule: the eight sentences
in `engine/net_guard.py` all name the party ("%r is a program target and this
run has no scope, so no connection was made"), while the scope modules' argument
validations ("empty target", "target must be a string") refuse a malformed
target and name no party at all.

A reader of a refusal therefore cannot tell from the sentence whether the
program refused, the application refused, or the run's target list refused. That
is the defect this record answers: the raiser has to supply the party, and the
three parties have to stay distinct rather than collapse into one word.

## How this was measured

    blackbox refusals . --guard-module engine.net_guard --scope-module engine.scope

on this tree. The counts above are that command's output; the sentences are
attributed by the module that emits them, never guessed from the words.

## Re-answered after the scope refusals were given their party

The type exists now: `engine/refusal.py` carries the three parties as constants
(`program_scope`, `app_guard`, `authorised_targets`) and a `Refusal` that cannot
be constructed without one, and `engine/scope.py`'s `ScopeDenied` requires the
party as a keyword. All 16 scope refusal sites in `engine/engagements.py` supply
`program_scope`, because that is what a `ScopeDenied` means: the program's stored
scope does not cover the target.

Re-measured on the same tree with those 16 sites converted:

    blackbox refusals . --guard-module engine.net_guard --scope-module engine.scope

1,358 sentences (1,193 distinct), 151 naming a party in their words, 1,207
naming none, 63 emitted from more than one module, and **10 with a party
supplied by the raiser** - the count that was zero by construction before. It is
10 rather than 16 because the reader keeps its own filters: a sentence shorter
than its minimum, or one that is only a reason code, is not a row.

What has not moved: the application's guard (`engine/security.py`'s `ApiDenied`,
115 construction sites in `app.py` and 17 in `engine/security.py`) still carries
no party, so a refusal from the guard still reaches a reader as a sentence and
not as a party's decision. That is the next half, and this record says so rather
than implying the count is now complete.

## Re-answered again: the guard's denials now carry a party too

`ApiDenied` is the application's general denial, and most of its 132 sites are not
a party's decision at all: `invalid_request`, `not_found`, `tool_not_found`,
`internal_error` and `upstream_unavailable` are a malformed request or an
unavailable dependency, and nobody refused a target. Forcing a party onto those
would have produced 132 statements about parties that did not speak.

So the rule is by code, not by type: `engine/refusal.py` names the codes that
carry a party's decision - `scope_denied`, `unauthorized`, `rate_limited`,
`not_configured` - and `ApiDenied` refuses to be constructed with one of those and
no party. A malformed request still needs none. The 8 `scope_denied` sites in
`app.py` supply `program_scope` (a program's stored scope, its conduct terms, its
rule about automated tools, or its excluded classes refused); the 13 party-code
sites in `engine/security.py` supply `app_guard` (a missing or revoked key, a
rate limit, a deployment with no key store).

Re-measured on this tree:

    blackbox refusals . --guard-module engine.net_guard --scope-module engine.scope

1,361 sentences (1,195 distinct), 151 naming a party in their words, 1,210
naming none, 63 emitted from more than one module, and **21 with a party supplied
by the raiser**, up from 10 and from 0 before any of this.

The number is smaller than the number of converted sites because the reader counts
sentences, and a denial whose message is assembled at run time is not a literal it
can read. That gap is stated here rather than closed by loosening the reader.

## The denominator was wrong, and is now stated

The counts above were of *sentences*, and most of those sentences were never
refusals. Three things in this tree look like a refusal and are not:

- a **tool script's own string** under `data/` - the tool refuses its own input,
  and the engine neither raised it nor can attribute it to a party;
- a **test fixture's string** - nothing is refused;
- an **argument validation** raised as `InvalidTarget` ("empty target",
  "target must be a string") - the caller passed something that is not a usable
  target, which is a malformed request and not a party's decision.

Counting them inflated the denominator and buried the number that matters. The
count now counts refusals, and both numbers are reported so the change is
visible rather than a quiet improvement:

| | old count (every sentence) | now (refusals only) |
| --- | --- | --- |
| sentences / refusals | 1,361 sentences | **823 refusals**, 538 not counted |
| name a party | 151 | **120** |
| name no party | 1,210 | **703** |
| party supplied by the raiser | 21 | 21 |

The 538 not counted are 538 sentences the old figure counted against this
question. What remains true after the correction: most refusals still name no
party in their words (703 of 823), and 21 of them carry a party supplied by the
raiser, which is the change this work made.

What the 703 still are, stated so the number is not read as one defect: upstream
failures ("HackerOne could not be reached"), state failures ("No run with that id
is kept"), and configuration failures. They are refusals a run records, and the
party for most of them is the application's own guard; they are not yet labelled,
and labelling them is the next honest step rather than a claim this record makes.

## Where the seven sentences came from

The comparison above runs between two different trees, and that has to be said
rather than left as a gap between two columns. Like for like, with the same
reader on both:

| | baseline tree `1653fd8` | this tree `60fade4` |
| --- | --- | --- |
| sentences | 1,354 | 1,361 |
| counted as refusals | 819 | 823 |
| name a party | 120 | 120 |
| name none | 699 | 703 |

The seven new sentences are the party work's own text: **four in the new
`engine/refusal.py`** ("the denial %r is a party's decision...", and "a refusal's
party must be one of %s..." three times) which are counted because they are in
`engine/`, and **three in the new `tests/test_refusal_party.py`** ("Target is not
in scope.", "Target is explicitly out of scope for this program.", "not in
scope") which are not counted because they are fixtures. So four of the seven
raised the "name none" count and three did not, and none of the seven came from
the code the change was about.

## What the 703 are, and which of them should have named a party

Sorting the 703 refusals that name no party in their words, by the exception they
are raised as and, where that is not enough, by what the sentence says:

| count | class | criterion |
| --- | --- | --- |
| **0** (was 12) | **a party's decision with no party: the real gap - closed** | raised as `ApiDenied`/`AccessError`/`LabRefused` and the sentence is a guard decision - an API key missing, revoked, expired or unissued, too many pending requests, access state unreadable, tool execution disabled on this deployment. All 12 are in `engine/access.py`. |
| 7 | the record already carries the party, the sentence stays silent | `party_supplied_by_raiser` is set; nothing to fix in the words |
| 351 | names a missing setting or a malformed input: no party exists | e.g. "max_hosts must be a whole number.", "program_source must be 'hackerone', 'intigriti' or 'bugcrowd'.", "No session called %r is stored here." |
| 139 | names a missing state: no party exists | e.g. "the document carries no version, so this build cannot tell which shape it is", "No such caller." |
| 52 | names an external source or its answer: no party exists | e.g. "HackerOne answered %d for the identity check.", "the callback service answered HTTP %s" |
| 142 | **unclassified** | the raise names no plain exception type the reader can see (the type is computed or reached through an attribute), so it is named here rather than forced into a bucket: `engine/run_plan` 22, `engine/secret_precision` 15, `engine/bugcrowd_report` 10, `engine/preflight` 9, `engine.tool_simulator` 8, `engine/settlement` 7, and the rest singly. |

So the number that decides the next piece of work is **12**, not 703. The rest are
refusals whose party does not exist (an upstream answer, a missing state, a
malformed input, a missing setting), and putting a party on them would be the
silent improvement the two columns exist to prevent, in the other direction.

## The 12 are closed, and the number that moved is the structural one

`AccessError` now carries the same three party names `ApiDenied` does
(`engine/refusal.py`): a code that states a party's decision - `unauthorized`,
`rate_limited`, `not_configured`, `scope_denied` - cannot be raised without one,
and a refusal whose raiser knows the party can name it even when the code does
not imply it. Thirteen raise sites in `engine/access.py` pass
`party=APP_GUARD`: the eleven that raise a party code (key missing, unknown,
revoked, expired, tool execution disabled, access state unreadable or
unavailable or unwritable, too many pending requests), the revoked-in-file
conflict, and the reissue conflict where the guard refuses because the caller is
not active. The first twelve are the twelve rows the classification above named;
the thirteenth is the same kind of decision, found by reading the module rather
than by the count.

`_access_denied` passes the party through to the `ApiDenied` it builds, which
would otherwise refuse to be constructed for a party code - the change would
have broken every access-layer refusal at run time, not at import time.

Re-measured on the same tree, same command:

| | before | after |
| --- | --- | --- |
| sentences / refusals | 1,361 / 823 | 1,361 / 823 |
| name a party in their words | 120 | 120 |
| name none in their words | 703 | 703 |
| **party supplied by the raiser** | **21** | **34** |

The word-level split does not move, and it should not: a party supplied by the
raiser is structure, not vocabulary, and these sentences say what happened
rather than who decided. The count that answers the question is the last row,
up by exactly the thirteen sites: `engine/access.py` 13,
`engine/engagements.py` 10, `engine/security.py` 6, `app.py` 5.

What is left of the 703 that a party would belong on: nothing. The other 691 are
an upstream answer, a missing state, a missing setting or a malformed input, and
a party on those would be a label with no referent.

## Evidence is bound to a commit, not to a branch

The rule, after #7 got past a comparison that should have stopped it:

**Every run records the sha it ran on, and a merge is allowed only of that exact
sha. If the branch moved after the run, the merge is refused and the run repeats,
however small the new commits look.**

It is a comparison, not a judgement, which is the point: it does not depend on
anyone remembering to be careful.

#7 is the worked example. The run that justified it was taken at 855 tests; the
branch then gained `61d105d` and `3068219`, both changing `blackbox/` with no
changelog entry, and the merge went ahead on the older run. The failure set on
the merged tree named two commits more than the control's six - the one thing the
evidence was supposed to exclude. Naming those two on the default branch at
`cb865b6` brought the set back to the same six. Those are this change's own
commits, so writing their entries is inside scope; the mis-attributed `daf087f`
entry is the part that was actually wrong, and correcting a wrong attribution is
not the same as describing someone else's change.

## The audit of "the gap is zero", answered

The claim was wider than the evidence. What is zero is the known gap in
`engine/access.py` as the classification above defined it, after the correction
below; it is not "the gap", because the classification still has an unclassified
bucket and a reader cannot close a number it cannot see. Each point, answered:

**The scoping, in one equation.** Before: 12 + 7 + 351 + 139 + 52 + 142 = 703.
After, measured on the corrected tree with the same command and the same reader:

| class | before | after |
| --- | --- | --- |
| a party's decision with no party: the known gap | 12 | **0** |
| carries a party supplied by the raiser | 7 | **16** |
| names a missing setting or a malformed input | 351 | 352 |
| names a missing state | 139 | 141 |
| names an external source or its answer | 52 | 52 |
| unclassified: the raise names no plain exception type | 142 | 142 |
| **total** | **703** | **703** |

The reader's own columns agree with that table without being told it: of the 703
it now finds 16 with `party_supplied_by_raiser`, where it found 7 before.

**The moves, row by row, because the totals can be right and the table still wrong.**
Measured, not reasoned: each of the 13 read in the reader's own output before and
after, by file and sentence.

Nine flipped from `party_supplied_by_raiser` false to true, and they are the nine
that are the guard's decision:

| sentence | before | after |
| --- | --- | --- |
| "Unknown or revoked API key." (4 sites) | 794, 836, 840, 844 - supplied false | 801, 843, 847, 851 - supplied true |
| "This key is %s." | 848 - false | 855 - true |
| "This key expired on %s." | 855 - false | 862 - true |
| "Too many pending requests from this address." | 1224 - false | 1231 - true |
| "This caller is revoked in the committed key file." | 1096 - false | 1103 - true |
| "That caller is %s. A key is issued to an active caller..." | 1013 - false | 1020 - true |

Four did not flip, and where each lands is a reading of its own sentence:

| sentence | class after | why |
| --- | --- | --- |
| "Tool execution is disabled on this deployment: no API key store is configured." | names a missing **setting** | it names the setting that is absent |
| "Access state cannot be read, so no key can be checked." | names a missing **state** | it names the access-state document, not a setting |
| "Access state is unavailable, so no key can be checked." | names a missing **state** | same |
| "The change was not saved. %s" | names a missing **state** | the change is the state document; the deployment detail is in the `%s` |

So the row arithmetic is: the gap row loses all 12 it held - 8 to the supplied
row, 4 to the two no-party rows; the supplied row gains those 8 and one more, the
reissue row, which came out of the state row; the setting row gains 1 (352); the
state row loses 1 and gains 3 (141).

0 + 16 + 352 + 141 + 52 + 142 = 703, and 12 + 7 + 351 + 139 + 52 + 142 = 703.

**Where a different walk is also consistent, and why the split is the only
disagreement.** Treating all four configuration rows as "names a missing setting"
gives 355 and 138, and that also sums to 703. The two walks differ only in how
the four are classified, not in the arithmetic: the rule used here is that a
sentence naming a configuration value the deployment must provide is a missing
setting, and a sentence naming a stored record or document that could not be
read or written is a missing state. Under that rule three of the four name the
access-state document. Anyone reading them differently moves up to three rows
between two buckets that both mean "no party owed", and the gap row stays 0.

**The row that was a state before the change, named.** It is the reissue
conflict: "That caller is %s. A key is issued to an active caller: reactivate it
first" at line 1013 before the change and 1020 after. That single row is the
movement ledger's closing entry: it left the state row and joined the supplied
row, which is why the state row loses one while the four configuration rows add
three.

**The rule, as precedence.** A refusal that decides something about a specific
caller or key outranks the name of a document: "This caller is revoked in the
committed key file" names a caller and a stored file, and it is a decision about
that caller, so it is the guard's. Where the sentence decides nothing about a
caller or a key, it is a setting or a state according to what it names - a
configuration value the deployment must provide is a setting, a stored record or
document that could not be read or written is a state.

**Which flag moved, and the footnote on the 120.** The row that left the
intersection is `engine/security.py`'s "Scope storage is unavailable on this
deployment." It lost `party_supplied_by_raiser` (app_guard before, none after,
because it is `not_configured`); it did not lose naming, and nothing entered the
naming set to compensate - measured: one row left the intersection, none joined,
and the naming count is 120 on both trees.

That row is also a **known false positive inside the 120**: the reader's
`party_words` for it is `["scope"]`, matched against the noun in "Scope storage",
not against a party. The sentence names no party. So the 120 carries at least one
row that does not belong in it, and that belongs beside the number rather than
inside it: 120 naming a party in their words, of which at least one is a word
match on a noun. The party work is not what put it there and not what removes it;
a reader that read the sentence rather than its words would.

**Expected before the run, not interpreted after.** For head `c8070f7`, both jobs
run the same collection: 5,496 tests collected locally on this sha, so
`tests (python 3.10)` and `tests (python 3.12)` are each expected to report 5,496
tests with 0 failures, and a job reporting a materially lower count is a job that
did not run the suite rather than a job that passed.

**Netlify: disposition chosen, and why.** Merge with it red, as a conscious
decision recorded here. The evidence for treating it as external rather than as a
code failure: the default branch's head (`dca9fa2`) carries no Netlify check at
all - five checks, all success - so these are deploy-preview checks that exist
only on a pull request; the same three fail on every head of this branch with the
same output, `Deploy failed`, on project `scanptc`, which is not the app under
test. Whether they are required to merge cannot be read (the protection endpoint
answers 403), so the honest statement is: an external red that does not run on
the default branch, merged past deliberately rather than removed from the
picture, and the merge commit is the record of that decision.

**1. Where the thirteenth site was.** Inside the 139 that name a missing state,
not inside the 142 and not outside the 823. Its sentence is "That caller is %s. A
key is issued to an active caller: reactivate it first", which reads as a state,
so the classification put it with the state rows. That is why the known gap was
12 by the classification and 13 by reading the module: the reading found one row
the criterion had filed as a state. The 139 loses that row and gains three of the
four configuration rows below, which is how it becomes 141.

**2. One site or two.** Two, and the earlier sentence that called the thirteenth
"the same kind of decision" understated it. The 13 are 11 that raise a party code
plus two that refuse because of a caller's state: the revoked-in-file conflict
and the reissue conflict. The count is 11 + 2 = 13, which is what
`grep -c 'party=APP_GUARD' engine/access.py` reports.

**3. The columns overlap, and they are not complementary.** A sentence can name
its party in its words and have it supplied by the raiser. Measured: 13 rows are
in both (14 before the change), so the union is 136 of 823, not 120 + 29 = 149
and not a difference. Nothing in the argument rests on subtracting them.

**4. The 13, and what "party" means here.** The party is the party that made the
decision, not the party affected and not the cause. On that definition the 13 do
not split the same way, and the uniform label was wrong for four of them:

| site | code | party | why that party |
| --- | --- | --- | --- |
| unknown or revoked key (4 sites) | unauthorized | app_guard | the guard checked the credential and refused it |
| key status is not active | unauthorized | app_guard | the guard read the caller's status and refused |
| key expired | unauthorized | app_guard | the guard applied the expiry it holds |
| too many pending requests | rate_limited | app_guard | the guard's own limit refused the request |
| caller revoked in the committed key file | invalid_request (409) | app_guard | the guard enforced the owner's committed revocation |
| reissue for a caller that is not active | invalid_request (409) | app_guard | the guard refused to mint a key for a suspended caller |
| no key store configured | not_configured | **none** | a deployment that is not configured has not decided anything; the sentence names the missing setting |
| access state unreadable / unavailable / not saved (3 sites) | not_configured | **none** | the same: the state could not be read or written, and the sentence names which |

So `not_configured` has left `PARTY_REQUIRED_CODES`, which now holds
`scope_denied`, `unauthorized` and `rate_limited`, and the seven `not_configured`
sites that had been labelled (four here, two in `engine/security.py`, one at the
HackerOne route in `app.py`) no longer carry a party. A configuration failure names its missing setting; a party on it
was a label with no referent, which is the same silent improvement this record
exists to prevent, in the other direction.

`LabRefused` gained the same treatment for its one authority class: an
`unknown_reader` is this deployment's allow-list refusing a reader it does not
carry, so it names the guard. Its other classes name a state or an input.

**5. The builder's strictness.** `require_party` refuses a party code with no
party, refuses a party value that is not one of the three (on every path,
including a code that does not require one), and permits a party on a code that
does not require one - which is how a raiser that knows the party can name it.
Tests walk the sets rather than an example: one loops over every code in
`PARTY_REQUIRED_CODES` through both `ApiDenied` and `AccessError`, one loops over
every code with an invalid party value, one pins the permitted case.

**6. The conversion, asserted rather than inferred.** `_access_denied` is now
walked over every code the access layer raises - `invalid_request`, `not_found`,
`not_configured` and every party code - and the test asserts `denied.party ==
exc.party` for each, including the codes that carry none, so a dropped or swapped
party fails rather than passing on the absence of an exception. A second test
reads `engine/access.py` and fails if it raises a code the conversion test does
not walk.

**7. What walks the construction sites.** Three things, with their limits stated:
the source scan in `tests/test_refusal_party.py` over every production module for
`ApiDenied(`/`AccessError(` with a party code (it caught the two `app.py` routes);
an AST sweep of the tree, which finds no `AccessError` construction outside
`engine/access.py` and the tests; and the code-walk test above. None of the three
sees a code computed at run time - `party=APP_GUARD if exc.code in
PARTY_REQUIRED_CODES else None` is the shape that passes a party through, and it
is not a literal a scan can read. That is the residual risk, stated rather than
closed.

**8. The completeness claim is a scan plus a reading, and it is labelled.** The
tree-wide AST sweep is the scan: no `AccessError` construction outside the module
and the tests. What the sweep cannot say is which *sites* ought to carry a party;
that part is a reading of each site, which is why the table in point 4 is the
evidence rather than the count.

**9. The CI claim, corrected twice.** The engine-answer gate passing is not CI
passing, and this record does not say "CI green". Separately: the three red
checks are **Netlify**, not Vercel - project `scanptc`, conclusion `failure`,
output title `Deploy failed`, details at the deploy page for each. They are an
external red standing in the way of the merge, not a code failure and not a
removal from the picture. Whether they are required to merge cannot be read:
`GET /branches/main/protection` answers 403 for this token, so "required" is
unknown and the merge condition is stated as unknown rather than assumed.

## The table, corrected once more: the reader counts sentences, not sites

Every row figure in this record is a **sentence**. One sentence raised at four
sites is one row, and a table built by counting sites and compared against
columns that count sentences will not reconcile - which is what happened to the
version above, and it is stated here rather than quietly replaced.

Measured on the final head `f6a2f35`, same command, comparing the reader's rows
before and after by file and sentence:

- **7 sentences gained** a party supplied by the raiser: "Unknown or revoked API
  key." (four raise sites, one sentence), "This key is %s.", "This key expired on
  %s.", "Too many pending requests from this address.", "This caller is revoked in
  the committed key file.", "That caller is %s. A key is issued to an active
  caller" (the reissue conflict, the row that was a state before), and
  `engine/security_lab.py`'s "Not an allow-listed reader".
- **2 sentences lost** one, both in `engine/security.py`: "Tool execution is
  disabled on this deployment: no API key store is configured." and the same
  sentence about `config/api_keys.json` holding no active key. Both are
  `not_configured`, which now owes no party.

Net: 7 -> 15 sentences of the 703 carry a party supplied by the raiser, not the
16 stated above, and the totals on this head are **1,361 sentences / 823 counted /
120 naming in words / 703 naming none / 28 with a party supplied**, of which 15
are inside the 703, 13 are in both sets and the union is 135.

**The words the 120 matched, counted** - so the false-positive note is a closed
number rather than a floor: 146 word matches across 120 rows (26 rows match two
words): `program` 74, `scope` 42, `policy` 10, `permission` 9, `authoris` 6,
`authoriz` 5. `program` and `scope` carry 116 of the 146, and they are the two
that are most often nouns - "Scope storage is unavailable" is the worked case.

**The diff from the previous hash, named.** `c8070f7` -> `f6a2f35` is one file,
`skills/engine-answers/refusal-attribution.md`, 47 insertions, no code. The
numbers and line numbers above were re-measured on `f6a2f35` rather than carried
over.

**Netlify, now established rather than accepted.** The same three checks fail on
two pull requests unrelated to this work - #23 at `a29bfd4` and #22 at `58fdac2`,
both `failure` on `Redirect rules - scanptc`, `Header rules - scanptc` and
`Pages changed - scanptc`. That is the evidence the earlier note lacked, so the
disposition is no longer "accepted as a risk": the red is external to this
branch, it does not run on the default branch, and the merge goes past it
deliberately.

## The ledger decomposed, and the two numbers that are still open

**Supplied, before and after, at row level (the reader's own totals):** 21 -> 28,
of which inside the 703 7 -> 15, in both sets 14 -> 13, union 127 -> 135.

**The sentences that changed, by name.** Seven gained a party, all counted and
none naming one in their words: "Unknown or revoked API key." (four raise sites,
one sentence), "This key is %s.", "This key expired on %s.", "Too many pending
requests from this address.", "This caller is revoked in the committed key file.",
"That caller is %s. A key is issued to an active caller" (the reissue conflict),
and `engine/security_lab.py`'s "Not an allow-listed reader".

Three lost one, all in `engine/security.py` and all `not_configured`: "Tool
execution is disabled on this deployment: no API key store is configured.", the
same about `config/api_keys.json` holding no active key, and "Scope storage is
unavailable on this deployment." - the last of which is the one that was in both
sets before and is in one set now, which is why the intersection fell by one
while the naming count stayed at 120.

**The limit on that decomposition, stated rather than smoothed.** Seven gained and
three lost is a net of four over unique sentences, while the reader's totals move
by seven, because a row is not a unique sentence: 63 sentences are emitted from
more than one module and each occurrence is a row. So the named list is the set of
*sentences* that changed; the row arithmetic is the reader's and is quoted from
it, not reconstructed here.

**What that leaves open, and it is arithmetic, not opinion.** The 703 still
sums, so setting-plus-state is 703 - 15 - 52 - 142 = **494**. The old split of
351/139 was built on the site-level pass and cannot stand next to a sentence-level
row count; the split of 494 between the two is a sentence-level re-classification
that has not been done. It is named here as open rather than filled with a
number that would look measured and would not be.

**The 120 is a dictionary count, not a false-positive count.** The column measures
"contains a word from the party dictionary": 146 matches across 120 rows, 26 rows
matching two words - `program` 74, `scope` 42, `policy` 10, `permission` 9,
`authoris` 6, `authoriz` 5. `program` and `scope` carry 116 of the 146 and are the
two most often used as nouns, so the warning stands beside the number - at least
one row is a false positive, "Scope storage is unavailable" being the worked case
- and turning that into a count is a follow-up, not a merge condition.

**Netlify wording, corrected to the tense that is true:** it *will be* merged past
by decision. The merge has not happened, and the hash is still moving.

## #27 merged: the numbers from the default branch, and the prediction rule

Merged at `59ae5ec`, on head `7af8b5c`. Re-answered on the default branch, which
is where these numbers get written down - they are identical to the branch head's,
because the merge added no code:

**1,361 sentences / 823 counted refusals / 120 containing a word from the party
dictionary / 703 naming none / 28 with a party supplied by the raiser**, of which
15 are inside the 703, 13 are in both sets, and the union is 135. Setting plus
state is 494, with the split between them still open.

**The expectation for this workflow, corrected.** Each test job reports
**5,484 tests, 5,474 passed, 0 failures, 0 errors, 10 skipped**. The number is not
the collected total: the workflow runs `python -m pytest -q
--ignore=tests/test_security_lab_container.py`, and that file holds exactly 12
tests. 5,496 collected minus 12 ignored is 5,484. A job reporting a materially
different count, or a higher skip count than the same job on the previous head, is
the one to stop on.

**The rule for predictions.** Predict from the workflow's own command, never from
a bare local collection. A prediction taken from a different command than the one
CI runs is a guess wearing a number's clothes, and it fails a merge condition for
a reason that has nothing to do with the code - which is what happened here: the
run was complete and the prediction was wrong.

**Netlify, as a decision that was made.** Merged past, with the three checks red
(project `scanptc`: Redirect rules, Header rules, Pages changed, all `Deploy
failed`). The evidence that they are external: the same three fail on PR #23
(`a29bfd4`) and PR #22 (`58fdac2`), and no Netlify check runs on the default
branch at all. The merge commit records the decision.

## The two defects of the 23:56 order: where each was closed, and the residue

**An absence in a search is not an absence in the tree.** The work above was
once recorded as "not started", on the evidence of a search for a word the
searcher had chosen and the tree did not use. It is the same error as reading
"never used" as "no exposure": the query was run, the result was empty, and the
conclusion was drawn about the tree rather than about the query. Whoever audits
this next will run a search of their own and can reach the same wrong conclusion,
so the closure is named by commit below rather than by description.

**One sha for the closure, because a range cannot be checked against a tree.**
The suppression defect was closed by **`e5c623b`** - "class filter: the decision
marks the findings, on the run path" - which is where `suppressed` became
`program_excluded_classes` and the read landed on the run path at
`app.py:2706`. The tests that pin it are **`d94b224`** ("tests: assert the
filtered decision on its new key") and **`d1ec841`** ("tests: the four-part
sentence, the legacy read, and the gate"). The party defect was closed across
`de3f25f`, `1653fd8`, `dca9fa2` and `59ae5ec`.

**The residue, listed rather than counted.** Thirteen sentences are counted,
emitted from more than one module, and name no party. Two of the thirteen involve
test modules. The eleven production ones, and which answer each gets:

| sentence | modules | why no party |
| --- | --- | --- |
| "The upload carried no bytes." | `app`, `engine.artefacts` | malformed input at the route, a state at the artefact store: **none to give** |
| "No artefact with that id." | `app`, `engine.artefacts` | missing state, both: **none to give** |
| "could not read %s: %s" | `hunt-scripts.interface_claims_register` | unreadable input: **none to give** |
| "Unknown or revoked API key." | `engine.access` (4 sites), `engine.security` | **carries `app_guard` at all five sites** - the one of the eleven that moved |
| "Tool execution is disabled on this deployment..." | `engine.access`, `engine.security` | `not_configured`, a configuration failure: **none to give** |
| "no target was given" | `engine.bugcrowd_report`, `engine.intigriti_report` | malformed input: **none to give** |
| "no http client available" | `engine.exposure`, `engine.redirects`, `engine.takeover` | missing setting: **none to give** |
| "The HTTP client is not available on the server." | `engine.hackerone_api` (3), `engine.intigriti_api` | external/state: **none to give** |
| "unknown refusal reason: %r" | `engine.observation.admissibility`, `.runs` | malformed input: **none to give** |
| "deprecation cycle at %s" | `engine.registry`, `scripts.apply_registry` | state: **none to give** |
| "the endpoint answered with an error line" | `engine.sources.asn`, `engine.sources.ct` | external source: **none to give** |

So the multi-module case is closed where a party exists (one sentence, five
sites, one party) and is a design answer everywhere else: ten of the eleven have
no party to give, and none of them is a site that was left untouched.

**The fixture is a fixture.** No production sentence in the tree is raised at two
sites with two different parties, so the multi-party property is demonstrated on
a two-module fixture - "Target is not in scope." with `program_scope` at one site
and `authorised_targets` at the other, read as two rows with two parties, and the
same sentence with `app_guard` at both read as one party at both. The property is
**demonstrated on a fixture because the tree does not exercise it**; it is not
verified on the tree.

## The three questions, answered before and after

Pre-fix tree `bc8b490` (the commit before `028d296`, the engine answers), then
the default branch at `0c59269`, then this branch at `5a5e4fa`. Same commands,
same reader.

| question | pre-fix `bc8b490` | main `0c59269` | branch `5a5e4fa` |
| --- | --- | --- | --- |
| refusals: counted / naming in words / naming none / party supplied | 819 / 120 / 699 / **0** | 823 / 120 / 703 / **28** | 823 / 120 / 703 / 28 |
| `suppressed` consumed | **recorded and not consumed** (1 producer, 0 traced readers, 0 test readers) | key renamed; `program_excluded_classes` **consumed** (13 producers, 1 reader outside tests, 19 in tests) | consumed, **14 producers** (the unconditional assignment), 1 outside, 19 in tests |
| routes: start sites / covered / unscoped / unknown | 266 / 19 / 205 / 42 | 266 / 19 / 205 / 42 | 266 / 19 / 205 / 42 |

Two of the three answers changed, which is the standard the order set. The third
is unchanged and that is the correct answer for it: this fix does not touch a
route that starts a tool, so a changed route count would have been the finding.

**The movement, stated so it is not read as a correction.** The numbers measured
on `0c59269` - 823 / 120 / 703 / 28 - are bound to that commit. The pre-fix tree
answers 819 / 120 / 699 / 0. Nothing measured on `0c59269` is retro-edited: the
world changed, the old number was not wrong.

## The rule for a refusal that owes no party: four classes

Written so a second person can apply it and get the same answer.

- **malformed input** - the sentence tells the caller what they must send, or
  names the field, value or shape their request lacked or carried wrongly. "Send
  the package as the multipart field 'file'", "program is required", "scope entry
  must be a string".
- **missing setting** - the sentence names a configuration value the deployment
  must provide and that is absent. "no API key store is configured", "This
  deployment sets one of X and Y but not both".
- **missing state** - the sentence names a stored record or document that could
  not be read, written or found. "No such caller.", "Access state cannot be read",
  "the document carries no version".
- **external source** - the sentence reports what an actor outside this tree did
  or failed to do: answered, refused, timed out, was unreachable. "HackerOne
  answered %d for the identity check."

**Precedence.** A decision about a specific caller or key outranks the name of a
document - "This caller is revoked in the committed key file" is the guard's,
because it decides about that caller. The class of a sentence that decides nothing
follows what it names.

## The split of the 494 is open, and this is its reason

The rule it was measured against had two classes and **no class for malformed
input**. Roughly 300 of the 546 rows that carry neither a supplied party nor a
computed type tell the caller what to send, so the old column of 351 was malformed
input and missing setting counted together, and the split of 494 into setting and
state cannot be produced from it. It closes when someone reads the 546 against the
four classes above.

No number is produced now, because producing one would mean either a reading
nobody is waiting on or a keyword count that moves with its patterns. **A number
that moves with the patterns is not a measurement.**

## The 120, with the floor replaced by a count

Of the 120 rows that contain a word from the party dictionary, **91 match on
nothing but `program` or `scope`**, and **29** match on one of those plus another
word. The 91, read in context:

- **16 name a party that refused** - the six `net_guard` run-scope refusals ("%r is
  not in this run scope, so the request was not sent", "the connection went to %r
  and the request claimed %r", and the rest), the eight program-scope refusals
  ("Target is explicitly out of scope for this program", "Target does not match any
  in-scope asset stored for this program", "The declared scope entry does not match
  the scope stored for this program", "No stored scope for that program", and the
  rest), and two program decisions ("This program does not allow automated
  testing", "Refused: this program does not enable collaboration").
- **75 match a noun** - field and file names ("program is required", "scope_mode
  must be 'program' or 'standard'", "program_profiles.json must hold an object
  under 'programs'"), external answers that mention a program as their object
  ("HackerOne has no such program for this account"), GitHub token scopes, and
  state sentences ("This program published no rule text").
- **1 stays ambiguous and is named rather than assigned**: "A program is selected
  and one argument looks like a URL that could not be checked against its scope."

The **29** rows that match on another word are not read in this pass and are the
stated residual. So the column is no longer "at least one is a false positive": it
is 120 dictionary matches, of which 91 match only on program or scope and 75 of
those are nouns, 1 ambiguous, 29 unread.

## A fast-forward to the default branch leaves the gate unrun

The engine answer gate runs on **pull requests**. A branch push is not one, so a
direct fast-forward to the default branch can satisfy the suite condition and
silently skip the gate condition - and the next time it will not be documentation,
and nobody will notice the gate was absent because the suite was green.

**The rule.** On a fast-forward to the default branch, the gate condition is
satisfied by the pull request it ran on, and the landing commit must state
explicitly: which PR, which sha the gate ran on, and that the diff between that
sha and the landing commit is documentation only. If the diff is not
documentation only, the fast-forward is not available and the change goes through
a pull request like anything else.

**The worked case, stated the way the rule requires.** `0c59269` landed by
fast-forward on top of `59ae5ec`. The gate ran on **PR #27** at **`7af8b5c`**. The
diff `7af8b5c` -> `0c59269` is one file, `skills/engine-answers/refusal-attribution.md`,
documentation only.
## How Blackbox #7 was merged, and what the evidence was

Merged into Blackbox's default branch at `fea4f17`. The evidence, stated with
its limit rather than around it:

- **Not a CI pass.** No workflow conclusion could be read for that repository:
  the token this work holds answers `403 Resource not accessible by personal
  access token` for its Actions API, before and after the push. That is why the
  run below exists, and it is a substitute for a conclusion, never a conclusion.
- **A run made as the workflow makes it.** CPython 3.12.16 - the interpreter
  the project declares - `pip install -e ".[dev,demo]"`, then `python -m pytest`.
- **Branch against control.** Head `3068219` = 855 tests, 1 failure, 4 skipped.
  Master at `88b9f98` = 852 tests, 1 failure, 4 skipped. The failure is the same
  test in both, `test_v110_changelog`, and it names the same six commits:
  `3ddeef6, 71418ba, 64f4229, 6acc9f3, bfd64d5, 77126fd`. None of the branch's
  commits is among them.
- **The claim is therefore "adds no new failure".** Not "the suite passes": it
  does not, and that failure predates the branch.

**Correction, and what it cost.** The 855-test run above was taken before #7's
last two commits existed. On the merged tree the same test named two more
commits, `61d105d` and `3068219`: both change `blackbox/` and neither was in the
changelog, and the entry written for the first credited `daf087f`, which is the
changelog commit rather than the change. So #7 landed with a failure set wider
than master's, which is exactly what the evidence was supposed to exclude. Fixed
on the default branch at `cb865b6` by naming those two commits - not the six,
which are still not this change's to describe. After the fix the failure names
the same six as master again.

#6 (`feat/android-manifest`) was measured the same way: head `153a339` = 878
tests, 1 failure, 4 skipped, the same `test_v110_changelog` naming the same six.
Its changelog conflicted with #7's, and the resolution rule was that both sides
must be pure additions: they were, five entries in total, so both sets were kept
and ordered newest first. Merged at `6254edc` after a run on the combined tree -
887 tests, 1 failure, 4 skipped, the failure naming the same six commits as
master - and the same run on the default branch after the merge.

**What the Dyson evidence in #6 is, and is not.** It is a reading of the shipped
app: `base.apk` (sha256 `cd6fc2d3...`, 117,817,796 bytes) decoded with androguard
4.1.4 and jadx 1.5.1, giving 252 components with 17 exported at targetSdk 36,
and 39,061 decompiled files over five dex. It is not the program's policy text.
A manifest says which components exist and which are exported; it does not say
what the program promises to accept, and nothing in #6 establishes that sentence.

## What this record can and cannot say about the CI gate

Two claims that are separate and must stay separate:

- **Ours:** the branch adds no failure. Observed, not inferred: the suite on
  `master` (`88b9f98`, Python 3.12.16, `pip install -e ".[dev,demo]"` then
  `python -m pytest`) is 852 tests with 1 failure, `test_v110_changelog` naming
  `3ddeef6, 71418ba, 64f4229, 6acc9f3, bfd64d5, 77126fd`; the same suite on the
  branch is 855 tests with the same single failure and the same six commits.
- **Not ours:** that pre-existing failure will keep the merge condition red, and
  fixing it would mean writing changelog entries for six commits that are not
  this change's to describe. It is out of scope, and the branch's greenness has
  to be read as "no new failure", never as "the suite passes".

## The exclusion rule is pinned by a test

Three exclusions, one test each in `tests/test_v150_refusal_party_reader.py`: a
tool script's own string, a test fixture's string, and an argument validation
raised as `InvalidTarget`. A fourth test pins the other direction - a sentence in
an unknown file or of an unknown exception type is **counted**, so a new kind of
sentence cannot quietly join the exclusions without someone deciding it should.
