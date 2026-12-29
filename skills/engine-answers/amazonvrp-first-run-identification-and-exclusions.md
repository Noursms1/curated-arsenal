---
name: amazonvrp-first-run-identification-and-exclusions
question: what identification, what exclusions and what pace does the first amazonvrp run use, and where does each one come from
answered_by: engine
---

# What the first amazonvrp run sends, excludes and how fast

## The question

Amazon VRP's policy names a way to identify a researcher, states its exclusions in
prose rather than as asset entries, and states a rate per service. A run that is
about to touch that estate has to answer three things before the first request:
what it sends as identification, which hosts it refuses, and how fast it goes.
Where does each of the three come from, and what happens when the policy does not
say?

## The answer

**Identification.** The policy's "How to Conduct Testing" section says, in its
own words, to use the User-Agent string `amazonvrpresearcher_yourh1username` while
testing. The profile carries a `required_headers` block built from that sentence,
as the template `amazonvrpresearcher_<username>`, and the function renders it from
the handle at run time.

The handle itself is not established here. `amazonvrpresearcher_nsmso1` is the
expected value from the handle the tests use - `tests/test_inventory_first_run.py`
renders with `nsmso1` and asserts that string - not a value read from the
deployment. The deployment's `ARSENAL_HACKERONE_HANDLE` is not in this repository,
so the value the first run will actually send is `cannot_determine` from here, and
the run is blocked until a read-back from the deployment matches the owner's
handle. The gate refuses when the handle cannot be rendered at all; it cannot tell
a rendered value from a right one.

Before this change the profile carried the identification entry but no header
block, so the function answered `policy_named_none` and the run sent no User-Agent
at all. A handle that cannot be rendered is now a refusal at the gate and again
inside the run, so the failure is a refusal rather than a default header nobody
chose.

**Exclusions.** The policy was read on 2026-12-18T13:50:00Z from
https://hackerone.com/amazonvrp, through the public program record
(`team.policy`), and the text is `data/policies/amazonvrp.md`. It states its
exclusions in prose, under Out-of-Scope Assets, so they are rules in
`engine/program_scope.py`, each carrying the sentence and section it comes from.
The list, literally as the policy names it:

- non-production assets, "(e.g. - test, qa, integ, preprod, gamma, beta,
  user-aliases, regions)" - matched as a whole label, or as the head or tail of
  one (`qa-`, `-qa`), never as a substring, so `concierge` is not read as `ci` and
  `devonshire` is not read as `dev`. Those eight words are the whole list: `ci` is
  not one of the policy's labels, and the `concierge` example is about how
  matching works, not about `ci` being excluded;
- "Anything with aws in the subdomain";
- "Anything that ends with \*.dev" and "Anything that is .a2z";
- "Anything that redirects to [midway-auth.amazon.com](http://midway-auth.amazon.com/)" and "Anything that redirects to AWS";
- the AWS IP space, "Security issues discovered in the AWS IP Space
  (https://ip-ranges.amazonaws.com/ip-ranges.json) are not in scope for VRP".

The AWS ranges are read from that URL before any host is decided; unreadable
ranges refuse every host rather than pass them, because a range nobody could read
is not a range that permits anything.

Redirects are never followed. `classify_redirect` answers after one root request,
because a redirect is only visible in a response, and it records the target and
stops: the excluded host is not requested. That is the difference between reading
where a host points and testing where it points to.

**Pace.** The policy's Scanning section allows limited automated use "with above
User-Agent applied" and caps it at 5 requests per second to a single service. That
is the policy's number and it is a per-service one.

The number the run uses is smaller, and it is not the policy's: `engine/estate.py`
holds the estate to one new host every ten seconds, which is 0.1 requests per
second for this policy, and the run takes the smaller of the two. The ten-second
spacing is an internal Arsenal decision about the breadth of an estate, not a
figure the program states, and this record does not offer an incident as its
reason: the account block that motivated the spacing is described in
`docs/HUNTING.md` without a date, which is not a record this file can stand on.

A profile that states no rate has no number and the run does not start, rather
than inheriting a default.

**Evidence.** `tests/test_inventory_first_run.py` (33 collected tests) holds each
of the three: the header renders from the handle and a missing handle is refused; every
named exclusion refuses with its sentence while production hosts are not refused;
redirects and the AWS space; the marketplace set equals the policy's set, and the
order is Arsenal's own - Egypt first - which is not a claim about the policy's
order; the estate number; and the run asks only allowed hosts, one root request
each, stopping on the first 429, Retry-After or challenge page with every later
host recorded `not_tested`.

**What this does not answer.** Whether the estate yields a reportable finding: the
inventory is passive by design and the run that follows it still needs the owner's
HackerOne credentials. This record answers how the run behaves, not what it will
find.
