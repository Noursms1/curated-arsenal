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
testing. The profile now carries a `required_headers` block built from that
sentence, as the template `amazonvrpresearcher_<username>`, and the function
renders it from the handle at run time - `amazonvrpresearcher_nsmso1` for this
handle, which is the value the tests assert. Before this change the profile carried the
identification entry but no header block, so the function answered
`policy_named_none` and the run sent no User-Agent at all. A handle that cannot be
rendered is now a refusal at the gate and again inside the run, so the failure is
a refusal rather than a default header nobody chose.

**Exclusions.** The policy states them in prose, so they are rules in
`engine/program_scope.py`, each carrying the sentence and section it comes from:
non-production labels (test, qa, integ, preprod, gamma, beta, user aliases and
regional labels), `aws` in the subdomain, `*.dev`, `.a2z`, a redirect to
midway-auth, a redirect to AWS, and the AWS address space. Labels are matched
whole, so `concierge` is not read as `ci`. The AWS ranges are read from the URL the
policy names before any host is decided; unreadable ranges refuse every host rather
than pass them, because a range nobody could read is not a range that permits
anything.

**Pace.** The policy's Scanning section allows limited automated use "with above
User-Agent applied" and caps it at 5 requests per second to a single service.
`engine/estate.py` computes one number from the plan before the first request: the
smaller of that per-service rate and one new host every ten seconds, which is twice the spacing of the 73-request,
75-host run that got an account temporarily blocked. For this policy that is
0.1 requests per second, ten seconds apart, with the window recorded beside it. A
profile that states no rate has no number and the run does not start, rather than
inheriting a default.

**Evidence.** `tests/test_inventory_first_run.py` (33 collected tests) holds each
of the three: the header renders from the handle and a missing handle is refused; every
named exclusion refuses with its sentence while production hosts are not refused;
redirects and the AWS space; the marketplace list equals the policy's, amazon.eg
first; the estate number; and the run asks only allowed hosts, one root request
each, stopping on the first 429, Retry-After or challenge page with every later
host recorded `not_tested`.

**What this does not answer.** Whether the estate yields a reportable finding: the
inventory is passive by design and the run that follows it still needs the owner's
HackerOne credentials. This record answers how the run behaves, not what it will
find.
