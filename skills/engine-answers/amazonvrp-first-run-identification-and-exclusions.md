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

The handle is the owner's, and three separate things stand between a run and a
header naming the wrong researcher. The click gate is the owner approving the run;
it is the only thing that makes the handle the owner's, and nothing in this code
replaces it. The declaration gate is the request naming a handle in its own text:
a name typed into a request is a declaration, not a click and not a token. The
agreement check below proves only that the declared handle and this deployment's
are the same string; it cannot prove the declared one is the owner's. `amazonvrpresearcher_nsmso1` is the value the tests render from their handle
`nsmso1`; it is not a value read from the deployment, and the deployment's
`ARSENAL_HACKERONE_HANDLE` is not in this repository, so the handle the first run
will actually send is `cannot_determine` from here.

That is enforced rather than promised. The two sides come from different places,
and neither can supply the other. `declared_handle` is the request's own
`hackerone_handle` and nothing else - not the environment's fallback, which would
make the check decorative. The deployment's value is read from
`ARSENAL_HACKERONE_HANDLE` in the child's own environment at
`engine/inventory.py:199-200`, and the job that starts the child carries no
deployment handle at all: a job that carried one could plant the value the check is
supposed to read, and then it would agree with whoever wrote the job. A test in
`tests/test_inventory_first_run.py` plants exactly that field in a job, sets the
environment to a different handle, and expects `handle_mismatch` with the request
count still zero. `engine/program_profiles.handle_agreement` compares
them, and `engine/inventory.run` calls it before the first request: a matching pair lets the
run go, a different value refuses with `handle_mismatch` naming both, a missing
deployment value refuses with `handle_deployment_missing`, and a run that declares
no handle refuses with `handle_declared_missing`. Each is a refusal, not a warning,
and each is covered in `tests/test_inventory_first_run.py` with the request list
asserted empty, so a refusal that still sent something would fail the test. Until a
deployment read-back matches the owner's handle, the first run refuses by name.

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
  `devonshire` is not read as `dev`. The `e.g.` matters: those eight are the
  examples the policy names and the ones the code implements, and the class they
  illustrate is not closed on them. `ci` is not one of the policy's labels, and the
  `concierge` example is about how matching works, not about `ci` being excluded;

- Arsenal's own additions to that class, kept apart from the policy's eight so
  each rule's source stays visible: `staging`, `dev`, `sandbox` and `uat` are
  refused too, by their own rule id and their own sentence, which says in words
  that it is this app's addition and not the program's. The policy excluded a
  class and illustrated it with `e.g.`; those four are standard names for that
  class, so refusing them implements the exclusion rather than inventing one. The
  matching is the same as the policy's - whole label, head or tail, never a
  substring - so `devonshire` is still not `dev`. The asymmetry decides it: a host
  wrongly refused is recoverable, a host touched while it was out of scope is not;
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
figure the program states. An undated note in `docs/HUNTING.md` mentions a block on
another program, and this file does not rely on it.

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
