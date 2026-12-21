# scope_read - review

**What it is.** Reads a program's saved scope pages and saved policy text and writes one JSON artefact: what the scope call returned, which asset identifiers are malformed, and the sentences that govern traffic - the identification header, the phrase a test account's username must carry, the exclusion of automated scanner output, and whether a rate is stated. It answers those questions before any traffic is sent, which is the only
point at which they can still change what goes out.

**Why it exists.** A hunt went out with the wrong header. The program's policy asked
for `X-Bug-Bounty: HackerOne-<username>` on every request; nothing in the pipeline had
read the policy before the first request, so nothing knew. This tool is the reading
step, placed where it cannot be skipped: it takes the policy as an input and refuses
to run without one.

**Checked against.** The Epic Games scope and policy as saved in `cases/raw/`:
two pages, the counts in `cases/epicgames-recon.json` reproduced from the same bytes
by `scripts/scope_read.py`, and the three rules extracted with the sentence that
states each. The suite also carries a policy that states a rate, so a "not stated"
answer is a check that fired rather than a pattern that never matched.

## Declared limits

- No network, at all. It cannot fetch a scope page or a policy, and a missing file is
  an error rather than an empty result.
- It extracts sentences by pattern. A rule phrased in a way its patterns do not match
  comes back as not found, never as absent.
- A rate reported as not stated means the terms it lists found no rate figure in the
  text it was given. It is not evidence that the program has no rate rule elsewhere.
- It does not decide whether a target is in scope. It reports what the scope call
  returned; the scope gate remains `engine/scope.py` and `engine/program_rules.py`.

## Where it can mislead

- A policy that states its rules in an image, a linked document or a ticket answer
  rather than in the policy text will read as silent. The absence is only as good as
  the text it was given.
- The account-phrase pattern needs both "must include" and a username word in the same
  sentence. A policy that puts those in different sentences reads as not found; the
  first version of this pattern also matched "reports must include reproduction steps",
  which the suite now holds closed.
- Counts are per page as saved. A caller that saves page one and forgets page two gets
  a total that is really a floor, so the artefact carries the next link beside the
  count.
