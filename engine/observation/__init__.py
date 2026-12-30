# -*- coding: utf-8 -*-
"""The observation model: what was run, what it showed, and what that is worth.

A finding is a claim about a target, and the product rests on one sentence being
true: *this is what Arsenal saw*. So the model keeps three records apart, and
keeps each of them honest on its own:

    run      one exchange with the target: the request and the response with
             their hashes, the tool and its version, the scope and policy checks
             that allowed it, the timing, the count of requests, and the reason
             when nothing was sent. engine.observation.runs
    verdict  what the run is worth as evidence for the claim: cannot_determine,
             supported, or not_supported. Only a contradiction produces
             not_supported, and a verdict pins the evidence set it judged.
             engine.observation.claims
    admiss-  whether the program would accept the finding at all: eligible,
    ibility  ineligible or refused. It sits beside the verdict and never inside
             it. engine.observation.admissibility

Around them sit the records that make a verdict reproducible: the pins
(engine.observation.pins), the per-read policy and scope snapshots over one
stored blob (engine.observation.snapshots), the review screen's preview, which
is bound to its inputs and is not a verdict (engine.observation.preview), the
word discipline that applies to the app's own words and not to a verbatim quote
(engine.observation.words), and the audit chain that carries a sequence, a
canonical payload and an anchor (engine.observation.chain).

What this package does not do: it does not decide whether a target may be
touched in the first place (engine.scope, engine.program_rules and
engine.program_profiles own that), and it does not send anything on its own
except through engine.observation.loop, which sends one read-only request and
nothing else.
"""

# The model's own schema generation. A record written under a different number
# is refused rather than read in part, the same rule engine.access applies to
# the state store.
SCHEMA = "arsenal-observation/1"
