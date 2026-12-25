# Bugcrowd-native: the client, the gate, and the shape of a report

Bugcrowd is the third platform this repository reads, and it is not Intigriti with
a different logo. Three things are its own, and each one changed a layer:

- it publishes a **researcher API** - the Hacker API - with a token the researcher
  creates, three scopes, and a handful of endpoints that return their own data;
- its rule about AI is **validation-shaped**: GenAI is allowed if the researcher
  manually reviews and validates the report before submitting it, and the terms
  do not ask for a disclosure of how the tool was used;
- its automation rule is a **runtime obligation**: if you notice performance
  degradation on the target systems, you must immediately suspend all use of
  automated tools. A checkbox cannot honour that sentence;
- and its severity is a **classification**, not a score: a pick from the
  Vulnerability Rating Taxonomy, with the priority that entry carries.

One structural rule is Bugcrowd's alone, and it decides which document the gate
reads first: the program brief supersedes the platform terms. So the brief is the
tighter layer, and a brief that forbids automated tools refuses the run whatever
the platform says.

The facts live in `config/bugcrowd.json`, quoted from the sources named there,
because the engine and the two tools read the same file. A quote that drifts from
its source fails `tests/test_bugcrowd_native.py`, which pins the wording.

## 1. The client: what a researcher can actually reach

Base URLs `https://hacker-api.bugcrowd.com` (US) and
`https://hacker-api.eu.bugcrowd.net` (EU), version prefix `/v1`. Documented at
`docs.bugcrowd.com/hacker-api`, read on 2026-12-22:

| call | what it answers | notes |
| --- | --- | --- |
| `GET /v1/engagements` | every engagement the account can take part in | newest first; no default limit; 1-100 per page |
| `GET /v1/engagements/{id}` | one engagement's attributes and links | 404 when it is not visible to the account |
| `GET /v1/engagements/{id}/scope` | in-scope targets, out-of-scope rows, `vrt_exclusions`, `vrt_version` | 404 `scope_not_published`; a paused engagement returns target values as `REDACTED` |
| `GET /v1/engagements/{id}/brief` | markdown plus structured safe harbour, collaboration, disclosure and reward range | 404 `brief_not_published`; only published post-launch versions |
| `GET /v1/submissions`, `/{id}` | the researcher's own submissions, with `vrt_id` and `target_id` on a single one | the only place the API carries a submission's VRT entry |
| `POST /v1/submissions?draft=true` | a draft submission | documented as **coming soon**, and its own text says it is not available yet |

**Authentication.** One header, `Authorization: Token <value>`, where the value
shown at creation already begins with the word `Token`. The client sends what it
was given, adds the prefix only when it is missing, and refuses another scheme
rather than rewriting it. A token is valid on one hacking platform only, so the
platform is part of the credential. The token is never logged, returned or
written: the cache key is a hash of it.

**What is not exposed**, checked rather than assumed: no taxonomy endpoint (the
VRT is published separately, so it is vendored), no severity-scale endpoint (the
P1-P5 scale is read from the taxonomy), no structured automation policy or rate
(the brief is markdown), no identity endpoint (so no handle), and no submission
write that works today. Each of those is a declared limit in the tools' output,
not something worked around.

## 2. The gate: a review attestation, and a stop condition

Intigriti's gate asks the researcher to disclose how AI was used. Bugcrowd's
terms ask something else, and the difference is the whole point:

> You manually review and validate any vulnerability report you've created with
> the help of GenAI tools before submitting it. (Reports determined to have been
> submitted without human review are subject to rejection.)

> You maintain the confidentiality and security of all confidential information
> that is made available to you or that you find in the program owner's data and
> assets.

So the questions are:

| question | refused when |
| --- | --- |
| Have you personally read and validated every claim in this report, including each reproduction step? | not answered `true` |
| Was a GenAI tool used anywhere in finding, testing or writing this up? | not answered at all - the answer decides which conditions apply |
| If a GenAI tool was used, did every use avoid sending it confidential program information, customer data or the finding itself? | AI was used and this is not `true` |

There is no disclosure sentence, because the platform does not ask for one. A
gate that demanded a narrative would be asking a question Bugcrowd does not ask,
and the answer it got would be fiction about a rule that does not exist.

**The automation sentence is not a checkbox.** "If you notice performance
degradation on the target systems, you must immediately suspend all use of
automated tools" is an obligation during the run, so it is carried as a rate and
a trigger, and `engine/bugcrowd_runtime.py` enforces it: two consecutive signs of
strain on one host - a timeout, a connection refused, or a 429/5xx in a tool's
own report - suspend every remaining automated check in that run, and the record
says which signal tripped it and at how many requests. It is a heuristic and it is
documented as one: a false stop costs a partial run, and a missed stop costs the
program's availability.

**Unvalidated volume is refused, not warned about.** The binding rule is the code
of conduct's (a report submitted without human review is subject to rejection).
The numbers behind the enforcement are in a staff post from 10 March 2026 - ten
consecutive invalid reports puts an account under review, and submissions
attributable to automated or AI-generated activity without sufficient validation
may bring a 30-day suspension - and the post is context, not a term: the config
marks it as such, the refusal says so, and the binding rule is quoted beside it.
The gate carries at most three reports per run, each with its own attestation,
which is below the count the enforcement starts from on purpose.

**The brief comes first.** A brief that forbids automated tools in words this
build recognises sets the profile to forbidden and the run is refused, because
the Standard Disclosure Terms say the brief supersedes them. A brief that is
silent leaves the platform's conditional posture: running is not forbidden, and an
unvalidated report is rejected.

## 2b. The counter that does not reset

The published enforcement number is ten consecutive invalid reports before an account is
reviewed. That is a penalty threshold, not a budget to spend, so the limit this build
enforces is **three**, and the three are not three per run: the count belongs to the
**program**, and it does not reset when a new run starts. A cap that resets with the run is
a formal cap.

What enters the counter is the submission that came back **unconfirmed** or **invalid**. A
correct finding does not enter it, and an accepted one does not either: the counter counts
the researcher's calibration being wrong, not the researcher's work. Accepted outcomes are
still recorded, so a reader can see that a report went out and came back clean, and so the
count is not a number that only ever grows for reasons nobody can check.

What clears it is a **documented review**: a named person, a note saying what the
calibration got wrong, and the submission ids that were reviewed. The review is appended,
not the ledger emptied, so "the count is back to zero" is a fact with a name and a date
against it. Anything recorded before the last review stops counting; anything after it
counts.

Where it lives: `engine/bugcrowd_calibration.py`, one ledger per program under
`data/calibration/` (gitignored: runtime records, not configuration), or the directory
`ARSENAL_CALIBRATION_DIR` names.

How it reaches a run, and what a run says about it:

* `pipeline.gate_for()` puts the counter on the gate as
  `gate["bugcrowd"]["calibration"]`: the program, the count, the limit with its note, the
  entries that count, the entries that do not and why, and the last review. A program at
  the limit blocks the gate with `bugcrowd_calibration_review_required` and the review it
  needs named, rather than refusing later and silently.
* `bugcrowd_submission.py` checks a batch through `run_verdict()`, which applies the
  per-run cap first and the program's count second. A batch that fits the cap can still
  cross the limit, and when it would, the run **stops and names the review** instead of
  quietly dropping reports.
* The refusal carries the arithmetic: what the program stands at, what this run would take
  it to, and the limit.

Two things it does not do, said plainly: it does not submit anything (this build drafts,
because the Hacker API's create-submission endpoint is documented as coming soon), and it
does not decide whether a report was valid. It records an outcome a person reported, and it
refuses the next run that would cross the limit.

## 3. The shape: the VRT, not a score

`engine/bugcrowd_vrt.py` reads the taxonomy vendored at `data/vrt/` (v1.19.1,
2026-07-08, Apache-2.0, hash checked by a test), and `engine/bugcrowd_report.py`
maps a finding into it. Three properties of the data decide how that is done:

- **an id is unique among its siblings, not across the taxonomy**, so the dotted
  path is what is matched and a bare id is accepted only when exactly one entry
  carries it;
- **a priority can sit on an entry that has children** - one sub-category in
  v1.19.1 does - so a lookup that reads leaves alone misses a priority that exists;
- **a null priority is "Varies", and it is not P5.** 86 of the 437 leaves decline
  to set one, and calling that Informational would invent the lowest severity for
  the entries the platform declines to rate.

Of the twelve classes this repository can report, ten have a VRT entry and two do
not. The map says which, and the two that do not are refused rather than filed
under the nearest heading:

| class | VRT entry | state |
| --- | --- | --- |
| subdomain_takeover | `server_security_misconfiguration.misconfigured_dns.subdomain_takeover` | mapped, P3 |
| cors_misconfiguration | `server_security_misconfiguration.unsafe_cross_origin_resource_sharing` | mapped, varies |
| exposed_file | `sensitive_data_exposure.disclosure_of_secrets` | needs a variant |
| open_redirect | `unvalidated_redirects_and_forwards.open_redirect` | needs a variant |
| authorization_two_account | `broken_access_control.idor` | needs a variant (P1-P5 across five) |
| missing_security_header | `server_security_misconfiguration.lack_of_security_headers` | needs a variant, and non-qualifying |
| hardcoded_secret | `sensitive_data_exposure.disclosure_of_secrets` | needs a variant |
| android_exposed_component | `broken_access_control.exposed_sensitive_android_intent` | mapped, varies |
| source_authorization_gap | `broken_access_control.idor` | needs a variant |
| policy_rule_gap | `broken_access_control` | needs a variant |
| android_insecure_build | none: no entry describes a debuggable or cleartext build | **unmapped** |
| android_dangerous_permission | none: no entry describes a package's requested permissions | **unmapped** |

What a submission refuses is the point of it: an out-of-scope or unlisted target,
a finding the taxonomy does not describe, an entry the engagement excluded (a
conditional exclusion is a note with the program's condition), a description over
the form's 25,000 characters, no proof of concept or no reproduction steps, a
proof of concept hosted publicly, a class on Bugcrowd's non-qualifying list
without a chained attack, and a report with no review attestation.

## The two tools

- `bugcrowd_scope_manifest` - a saved engagement, scope and brief in, the
  inventory a run is planned against out: targets with type and reachability, the
  out-of-scope rows, the VRT exclusions, the brief's structured facts and its
  text, the rate and automation rule it states, and the API's own limits.
- `bugcrowd_submission` - a finding, an inventory and an attestation in, the
  submission draft with its VRT entry out, or the reasons it cannot be one.

Both are registered with an honest output class (`emits_no_findings`), both carry
argv in the run record because they run through `engine/runner.py`, and both have
their limits written in `data/reviews/`.

## What is still open

- **No submission.** The create endpoint is documented as coming soon, so the
  draft is text for the web form.
- **A variant is a pick, not a guess.** A class that lands on an entry with
  variants comes back with the variants and their priorities; the choice is the
  severity, and it belongs to the researcher.
- **Prose exclusions are not read.** The structured scope and `vrt_exclusions`
  are what a decision is made from; a sentence in the brief is carried as text.
- **The brief's automation rule is read narrowly.** A named phrase list, with the
  sentence quoted; a prohibition worded another way is a gap, not a permission.
- **Egypt payout availability was not established** by the survey that started
  this work, so nothing here asserts it either way.
