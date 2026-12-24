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
