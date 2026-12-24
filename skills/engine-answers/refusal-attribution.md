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
