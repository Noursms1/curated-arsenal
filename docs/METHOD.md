# The missing guard

The question is not "is there an XSS on this page". It is: **where does the same guard exist in ten
places and is missing in one?** That difference is the bug, and no scanner sees it, because no
scanner reads the code.

Invented 21 Dec 2026 in answer to his instruction to invent a method rather than describe the
problem. It carries the inventor's name on being wrong if it fails.

## The steps, per target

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

The five wired angles ask whether a page reflects what was sent to it. This one asks whether two
pieces of code that should be identical differ, which is a question about the application's own
structure. It also produces the object path the IDOR angle needs, which the loop otherwise has no
way to find.

## The verdict condition

If it produces no lead across **three cycles**, it is a failed method and gets dropped. The lead
count is recorded per cycle in `docs/HUNT-LOG.md` so the verdict is measurable rather than a feeling.

| cycle | target | hypotheses formed | requests sent | leads | outcome |
| --- | --- | --- | --- | --- | --- |
| 1 | - | - | - | - | not yet run |

## What it cannot do

It needs something to read: a repository in scope, or a bundle with a source map. For a target that
serves only minified code with no map, step 2 has no input and the method stops at step 1 - which is
recorded as `cannot_determine` with "no readable code" as the reason, never as a clean result.
