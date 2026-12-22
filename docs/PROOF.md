# Proof: detection is a candidate, impact is the finding

A tool that fires gives a **pair** - the request and the response that show the condition. That
proves detection. A report built on detection alone comes back informative, which is the outcome
this stage exists to design out.

A candidate becomes a finding when it also has:

1. **the exploitation exchange** - the request that shows the effect and the response that carries
   it (the script executed, another user's object returned, the internal address reached);
2. **a rendered proof** when the effect is visual - a screenshot of the alert, of the returned
   data, of the reached service. Readable at phone size, cropped to the effect.

The two are kept apart and both are required: `pair` proves the check fired, `impact` proves the
effect. A payload with one and not the other is recorded as `cannot_prove` with the reason.

## The ceiling, in code

`engine/proof.py` holds the rules a proof may not cross, and `policy_check()` refuses a plan
before anything runs:

| rule | what it forbids |
| --- | --- |
| `read_only` | the proof creating, editing or deleting anything |
| `minimum_effect` | the largest available effect instead of the smallest that demonstrates the condition |
| `no_bulk_data` | real user data beyond what the proof itself needs |
| `no_persistence` | anything left behind: an account, a payload that stays, a scheduled change |
| `no_escalation` | chaining into a second system or a wider privilege |

A plan that does not say it is read-only does not get the benefit of the doubt: absent means not
permitted.

When the only way to demonstrate an effect would cross one of these, the finding is
**`blocked_by_policy`** and is not exploited further. A finding that says "cannot prove" is worth
more than one that quietly broke a program's rules to look convincing.

## What the loop records

`engine/investigation.py` runs `proof.judge()` on every vulnerable attempt. The case file carries
`proof: candidate | proven | cannot_prove | blocked_by_policy` next to the verdict, so a
`vulnerable` verdict and a `proven` finding are visibly different states and nobody can report one
as the other.

## What is not built yet

The render step itself. It needs a browser that can execute the page - the effect "the alert
fired" is a visual fact that a curl response cannot show - so the proof stage runs the cloud
browser for the render, and that cost is per candidate, not per run. Until it is wired, a visual
kind stops at `cannot_prove: the effect is visual and no rendered proof was taken`, which is the
honest state.

## The Android proof stage

The proof stage has a second surface, and its bounds are its own: a mobile proof
runs inside a program's policy about devices, builds, instrumentation and user
interaction, and it is a report only when a human chain stands behind it. Those
bounds are four named refusals in `engine/mobile_proof.py`, with the program's
words quoted where the policy is the source. See `docs/MOBILE-PROOF.md`.
