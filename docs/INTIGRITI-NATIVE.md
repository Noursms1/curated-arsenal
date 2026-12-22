# Intigriti-native: the client, the gate, and the shape of a report

Intigriti is not a relabelled HackerOne, and treating it as one produced three
wrong things at once: a scope nobody had read, a gate that could not be asked
the question Intigriti's terms ask, and a report written for another platform's
form. This document is what replaced them, layer by layer, with the source each
claim came from.

The facts live in `config/intigriti.json`, quoted from the sources named there,
because both the engine and the two tools read the same file. A quote that drifts
from its source fails `tests/test_intigriti_native.py`, which pins the wording.

## 1. The client: what a researcher can actually reach

Base `https://api.intigriti.com/external/researcher`, version `v1`, documented as
beta. Checked against the live API on 2026-12-22 with the researcher's own token:

| call | what it answers | observed |
| --- | --- | --- |
| `GET /v1/programs` | every program the account can see | 200, `maxCount` 237, `limit` up to 500 |
| `GET /v1/programs/{id}` | domains, rules of engagement, links | 200 for 15 of 20 sampled; the other 5 answered 403 |
| `GET /v1/programs/{id}/domains/{versionId}` | one domains version | 200 |
| `GET /v1/programs/{id}/rules-of-engagements/{versionId}` | one rules version | 200 |
| `GET /v1/programs/activities` | scope and rules changes with both version ids | 200, `maxCount` 9637 |

**Authentication.** The documentation disagrees with itself: the Authentication
page and the OpenAPI document say `Authorization: Bearer <PAT>`, the
Configuration page says the PAT is the username and password for HTTP basic. The
client tries the documented schemes in order and keeps the one that answered;
Bearer answered 200 on the first call. A 401 under every scheme is a rejected
token, a 403 is a token that was understood and a request that is not allowed
(which is also what Intigriti answers when a program's terms changed since you
accepted them).

**What is not exposed**, checked rather than assumed: `/programs/{id}/submissions`,
`/submissions`, `/me`, `/severities` and `/bounties` all answer 404
`NFOUND001`. So there is no submission endpoint, no identity endpoint, no
severity scale, no bounty table and no vulnerability-type list. Each of those is
a declared limit in the tools' output, not something worked around.

**The vocabulary, and where the documentation is wrong.** The published table
says the domain types are `URL`, `IOS` and `IP range`; the live API sends `Url`,
`iOS` and `IpRange`, with the same numbering. The published tier table stops at
five; the live API also sends `Tier 4` (id 6) and `Tier 5` (id 7). The rule this
repository follows is that the **value** is read, case-insensitively and ignoring
spaces, and the id is only a fallback - a table read from memory would have
turned every `Url` row into an unrecognised type.

## 2. The gate: an attestation, not a prohibition

HackerOne's gate is mechanical: a program that forbids automated tools refuses
the run, in the program's own words. Intigriti's terms are not that shape. The
Community Code of Conduct permits and encourages AI, and then requires:

> Personally identify and verify the vulnerability before submitting it. All
> findings must be based on issues you have directly discovered, tested, and
> understood.

> Be open and transparent about the use of AI. Disclose when and how AI was used
> in your submission.

> Reports that appear to be unverified AI output, contain fabricated elements, or
> demonstrate a lack of technical understanding may be closed without response,
> subject to longer validation times and could lead to removal from the platform.

The penalty is discretionary: "failure to comply ... will result in warnings or
sanctions. Every individual case will be carefully reviewed by our community
board of experts". That is why the gate cannot be a yes/no read from a program
record. It asks the researcher, before the run:

| question | refused when |
| --- | --- |
| Did you directly discover this finding? | not answered `true` |
| Have you tested it on the target yourself? | not answered `true` |
| Do you understand why it works well enough to explain the impact and the fix? | not answered `true` |
| Was an AI tool used? | not a boolean |
| When and how was AI used? | AI was used and the answer is under 20 characters |

What the gate refuses is only what the code of conduct makes impossible. An
unanswered attestation is a refusal for the same reason an unreadable policy is
one: silence is not an answer, and reading it as "no AI was used" would be the
agent answering a question that belongs to the researcher.

**The answers travel.** `engine/intigriti_conduct.verdict` returns the answers,
the outcome, the quotes and the source; `pipeline.gate_for` puts the block on the
gate, and the run record keeps it under `intigriti_conduct`. The submission
tool refuses a finding whose attestation is missing, and writes the disclosure
line from the researcher's own words - not from a template, because a generated
sentence would be the report talking about itself.

A program that forbids automated testing still outranks the attestation: a run
the program forbids is not made permitted by an answer about the finding.

## 3. The shape: Intigriti's fields, filled once

| field | where it comes from |
| --- | --- |
| submission title | the finding |
| asset | the program's own asset list, matched by host and path, tier checked |
| endpoint | the finding, checked to be under the asset it is reported against |
| vulnerability type | the class library's name, marked as a suggestion: the form's list is not in the API |
| CVSS and severity | the score decides the level on Intigriti's scale: Low 0.1-3.9, Medium 4.0-6.9, High 7.0-8.9, Critical 9.0-9.4, Exceptional 9.5-10.0 |
| details | the finding |
| impact | the finding: technical, user and compliance |
| recommended solution | the finding |
| IP used for testing | the finding, when it has one |
| attachments | the finding's evidence, which belongs here and not on a third-party host |
| AI disclosure | the attestation |

What the submission refuses is the point of it: an asset the program excluded, an
endpoint outside its asset, a severity that contradicts its own score, an
informational finding with no level on the scale, a finding with no evidence, a
proof of concept hosted off the platform (the code of conduct asks for an
attachment instead), and a run whose questions are unanswered.

## The two tools

- `intigriti_scope_manifest` - a saved program record in, the inventory a run is
  planned against out: assets with type, tier and reachability, the rules as
  fields, the gaps a run must respect, and the API's own limits. Reads a file,
  sends nothing.
- `intigriti_submission` - a finding, a program record and an attestation in, the
  submission draft or the reasons it cannot be one out. Reads files, sends
  nothing, submits nothing.

Both are registered with an honest output class (`emits_no_findings`: an
inventory and a draft are not findings), both carry argv in the run record
because they run through `engine/runner.py` like every other tool, and both have
their limits written in `data/reviews/`.

## What is still open

- **The vulnerability type is a suggestion.** Intigriti's form offers a list the
  API does not carry, so the value has to be confirmed in the form.
- **No CVSS arithmetic.** A score and a vector are both required and both
  checked for shape, but the score is not recomputed from the vector.
- **Prose exclusions are not read.** The tier is the only structured exclusion
  Intigriti publishes.
- **No submission.** There is no endpoint to submit to, so the draft is text.

## The two surfaces in the page

Both layers are in the app now, not only in the tools.

**The program card** carries the manifest: the asset inventory with each row's type and tier and
whether a host scan can reach it, the rules of engagement as fields (the automation limit, the
required header, safe harbour), the gaps a run has to respect, and a list of what the researcher
API could not tell you. That last list is deliberate. A card that looks complete when the API
returned little is the same defect as a tool that reports a clean target without checking, so the
card says where Intigriti's API stops: no submission, identity, severity, bounty or
vulnerability-type endpoint; a program in the overview that answers 403 in detail; the tier table
the published documentation does not fully list.

**The submission draft** has a surface too, because the one artefact a hunter actually hands over
is the report. A finding goes in as JSON, the server composes the draft against the program's own
assets and the code-of-conduct attestation, and the page shows the fields in Intigriti's order with
the severity their scale assigns and a copy button for the whole draft. A refusal comes back with
its field, its reason and the rule it came from, so the page shows what to fix rather than a
failure: an asset the program excluded, an endpoint outside its asset, a severity that contradicts
its own score, an informational finding, a finding with no evidence, a proof of concept hosted off
the platform, and an unanswered attestation.

Two rules hold on both surfaces: nothing the API does not expose is invented, and the page does not
offer a run the gate would refuse - it shows why the run would be refused instead.
