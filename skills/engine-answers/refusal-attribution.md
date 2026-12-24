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
