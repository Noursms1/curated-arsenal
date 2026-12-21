# The missing guard, and the mirrors that show it

**Before any hunt work, read `docs/HUNTING.md`.** It holds the standing rules, the
permission and rate rules, the trace states, the stage order and the failure modes
that have already been paid for. This document is about method changes; that one is
about running a hunt.

## The hard rule, before anything else

**Every mirror must be named in the program's own scope.** Staging is frequently out of scope, and
touching it can get the account banned. A mirror that is not in scope is not a mirror, it is a
different target. So the enumeration is built to be incapable of producing an out-of-scope host: it
takes its candidates from the program's asset list as the API returns it, and never from DNS
discovery, certificate transparency, or a guess about what a company usually runs. If the asset list
does not name it, it is not enumerated.


The question is not "is there an XSS on this page". It is: **where does the same guard exist in ten
places and is missing in one?** That difference is the bug, and no scanner sees it, because no
scanner reads the code.

Invented 21 Dec 2026 in answer to his instruction to invent a method rather than describe the
problem. It carries the inventor's name on being wrong if it fails.

## The differential engine, which runs first

The missing guard is one way to find a divergence. This is the general one, and it is cheaper than
guessing paths because every mirror is another chance for a difference to show.

1. **Enumerate the mirrors, from the asset list only.** Every surface that should behave
   identically: staging only where the scope names it, `api/v1` against `api/v2`, `www` against
   `app`, sibling subdomains running the same application, different tenants.
2. **Send the same request to every mirror.** Record status, headers, body size, body hash.
3. **Any divergence is a lead, not a finding.** The divergence is the question, not the answer.
4. **Blackbox answers it**: which side has the guard, which side is missing it, and what the
   difference reaches.
5. **Confirm with a real object**: an id that is not yours, or a request with no auth at all.

## The steps, per target, when the divergence is in code

1. **Gather what is public.** Any repository the scope names; the JS bundles the site serves; source
   maps where they exist, because a source map opens the original code of a closed-source site.
2. **Build the call graph with Blackbox.** Every handler, which ones take an id, which ones check
   ownership, who calls whom.
3. **Compare siblings.** A handler taking `invoice_id` that returns 403 on an id you do not own has
   the guard. Its sibling taking `document_id` that never checks is missing it. That is the
   hypothesis: it comes from a difference in the code, not from a guess about behaviour.
4. **Verify with the fewest requests that can settle it.** One request with an id you do not own,
   one with no authentication at all. Not a hundred requests against a guessed path.
5. **If it holds, establish impact.** What data, how many objects, what an attacker gains. Blackbox
   impact analysis is this step; a lead is not a finding until it passes it.
6. **If it fails, record why and form the next hypothesis on the same target.** A failed hypothesis
   is not a reason to move to the next program.

## Why it can produce what the rotation cannot

The wired angles ask whether a page reflects what was sent to it. This one asks whether two
pieces of code that should be identical differ, which is a question about the application's own
structure. It also produces the object path the IDOR angle needs, which the loop otherwise has no
way to find.

## Who decides what, and who is allowed to say a result is real

Three roles, and they are not interchangeable. Keeping them apart is what makes each one's value
measurable instead of pooled.

- **The method decides what is worth analysing.** Which programs, which surfaces, which families,
  which path, which hypothesis. That judgement is the method's and nothing else's.
- **The control gate enforces whether a comparison is valid enough to move on.** A surface that
  answers a path that cannot exist is a catch-all and its rows are void; a 429 or a 403 is an answer
  about the limiter or the front door and never a security conclusion; two surfaces that have not
  been shown to be the same application are not mirrors. If the gate is not satisfied, the
  comparison does not happen, and the surface is dropped rather than compared anyway.
- **Blackbox analyses the impact of what reaches it, and it does not grant legitimacy to a result
  that preceded its analysis.** Its role starts at the impact step. A comparison that dies at the
  control or at the explanation gate died before Blackbox was involved, and the report says so.

Two consequences for how cycles are reported, both binding. A cycle may never be described as one
Blackbox prevented from producing a false finding unless a candidate actually reached the impact step
and Blackbox was the thing that killed it. And when nothing reaches the impact step, the report says
plainly that Blackbox was not invoked in that cycle. Crediting the tool for a rejection the method
made makes the tool look better than its own measurements support.

## The verdict condition

If it produces no lead across **three cycles**, it is a failed method and gets dropped. The lead count,
the mirror count and the divergence count are recorded per cycle in the table below, so the verdict
is measurable rather than a feeling.

| cycle | target | mirrors (all in scope) | divergences | hypotheses formed | requests sent | leads | outcome |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | snapchat, epicgames, airbnb | 81 in-scope URL assets read, 18 probed | 0 inside a family | 0 | 18 | 0 | no lead; see `docs/HUNT-STATE.md` |
| 2 | discourse (repository) | no mirrors: a repository, not a host | 0 | 1 (the missing guard) | 0 | 0 | no lead; the guard question needs a call graph the tool does not have for Ruby |
| 3 | shopify | 6 surfaces probed | 0 survived explanation | 1 | 18 | 0 | no lead; `cases/shopify-recon.json` |
| 4 | goldmansachs | 3 surfaces probed | 0 - no comparable pair | 0 | 9 | 0 | no lead; the control gate closed it, `cases/goldmansachs-recon.json` |
| 5 | rockstargames | 3 surfaces probed | 3 measured, 0 reaching impact | 2 | 15 | 0 | no lead; `cases/rockstargames-recon.json` |

The mirror count and the divergence count are reported every cycle next to the lead count, so the
three-cycle verdict rests on numbers and not on a recollection of how it felt.

**The verdict, applied to itself.** The condition has been met and passed: five cycles, zero leads,
every divergence explained before it reached impact. By this document's own rule the differential
method is a failed method for the programs it was pointed at, and saying otherwise would be the kind of
recollection this table exists to prevent. What the cycles did establish is narrower and still worth
keeping: the control gate reliably removes catch-alls and unresponsive hosts, and equivalence can be
proven cheaply by body hash. What they did not establish is a single candidate worth an impact
question. The honest next step is the rotation in `scripts/investigate.py` on the next program rather
than a sixth differential sweep, unless the method is changed first - for example by pointing it at
code in scope rather than at page shells.

## What it cannot do

It needs something to read: a repository in scope, or a bundle with a source map. For a target that
serves only minified code with no map, step 2 has no input and the method stops at step 1 - which is
recorded as `cannot_determine` with "no readable code" as the reason, never as a clean result.
