# The pipeline, and where each file sits in it

Everything in this repository serves one of three stages. Nothing sits outside
them. This page is the index; each entry names the file and the document that
owns the detail, so a reader does not have to infer the layout from filenames.

## 1. Discovery - what is this target, and what may we touch

| File | What it answers |
| --- | --- |
| `engine/sources/*.py` | Who knows about this host: `archive.py` (Wayback, Common Crawl, urlscan, OTX as peers), `ct.py` (certificate transparency), `dns_intel.py`, `asn.py`, `cdn.py`, `fingerprint.py`, `endpoints.py` (OpenAPI and archive-derived paths), `whattotest.py`, `http.py`, `states.py`, `cache.py` (a provider that is down is filled from the kept answer, with its date). |
| `engine/recon.py` | Runs the sources and merges what they said, naming each provider. |
| `engine/surface.py` | Which host of a scope is worth asking: ranks every in-scope host by its job (search, login, sso, oauth, redirect, invite, reset before marketing pages), asks the archives for parameterised URLs first, and names a host with none as `no_archived_parameterised_url` instead of running against it. The homepage is the fallback, not the start. |
| `engine/scope.py`, `engine/access.py`, `engine/engagements.py` | What we are allowed to test, under which programme, and whether that permission is stated. |
| `engine/program_sources.py`, `program_rules.py`, `program_profiles.py`, `program_brief.py`, `program_headers.py` | The programme's own rules: rate, automation verdict, required headers, what the card says. |

Detail: `docs/RECON.md`, `docs/ACCESS.md`, `docs/SECURITY.md`.

## 2. Validation - is the finding real, and can it be proved

| File | What it answers |
| --- | --- |
| `engine/pipeline.py` | The plan: which check runs on which URL, what each one costs, and which are refused (a check that can write, a check with no measurable count, a check on a host the run was not authorised for). |
| `engine/runner.py` | One tool process, its envelope, its stderr, its timeout. |
| `engine/replay.py` | The payload loop shared by the tools: one prepared request per candidate. |
| `engine/validation.py` | Did the finding survive a re-issue, and does it carry its proof pair (request bytes, response bytes, status)? |
| `engine/controls.py` | **The file that decides whether any silence means anything.** A check runs against a local target built to contain the flaw before its silence on a real target is read as clean. Unproven is a state, not a pass. |
| `engine/findings.py` | What counts as a finding at all: a tool saying it could not assess its target is a diagnostic, never a finding. |
| `engine/history.py`, `compare.py`, `failures.py` | What changed since the last run, and why a check failed. |
| `engine/source_review.py` | The nested-resource authorization pattern: a global model finder (`Issue.find(params[:id])`) in a child action whose only authorization covers the parent. Four controls prove it fires on two planted spellings and stays silent on the parent-association and load-then-authorize idioms. Zero network requests, asserted by a test. Everything it produces is a lead by construction - reachability needs a route, exploitation needs two accounts. |
| `engine/class_library.py` | The six elements a finding must have - class mapped to a published taxonomy, detection, proof, demonstrated exploitation, remediation, acceptance likelihood - and the rule that a record without demonstrated exploitation is a lead. Taxonomy mappings are recorded as unverified until checked. |
| `engine/program_intel.py` | Program intelligence from the API alone: what each program exposes (pays, triage, signal requirement, trial reports, credentials, scopes, policy), what it does not (bounty table, response times, resolved counts, accepted and informative classes, disclosed reports), a reach score from the exposed fields, and the class worth running per program. Never a payout estimate. |
| `engine/test_governance.py` | The ten-field test contract and the eight-state lifecycle: nothing runs until the contract is complete, a positive and a negative control are both required, and INCONCLUSIVE is kept apart from REJECTED so the acceptance rate is not corrupted. |
| `engine/evidence_contract.py` | The Evidence-First Finding Contract: evidence, control, context, reproducibility, confidence, scope and provenance, each refused when missing, with confidence derived from the control and reproducibility meaning the input is stored. |
| `engine/acceptance.py` | Candidate to validated to accepted, each transition with its condition, nothing promoted by hand, and the KPI read from the records: accepted over validated, with false positives and undecided counted separately. |
| `engine/anti_patterns.py` | The rules from `docs/ANTI-PATTERNS.md` a run cannot argue with: a target is admitted only from structured scope with automation permitted, a signal can never be a finding, a finding needs an impact and a control that fired, a counter counts proven items and never matches, and stale evidence drops a finding back to a lead. |
| `engine/redirects.py` | Open redirect: asks a host to send a link to a host we control the string of, and reads only the status and the `Location` header. Never follows the redirect, and compares parsed hosts so a domain that merely contains the probe string is not a match. |
| `engine/exposure.py` | Three checks that only read a response: CORS reflecting the caller's origin, an exposed `/.git/HEAD`, `/.svn/entries`, `/.env`, `/.DS_Store` or `/server-status`, and which security headers are absent. Each is proven against a stubbed response built to contain the flaw, a soft 404 must not count, and a missing header is reported as absence rather than as a finding. |
| `engine/takeover.py` | Subdomain takeover on the hostnames the scope API returns: the CNAME, whether its target still has an address, and the provider's missing-site text. Proven at the resolver rather than over HTTP (`tests/test_takeover.py` swaps the resolver and the page read), and it never states that a name is claimable - a finding here is a live liability. |
| `engine/authorization.py` | The two-account class: one object asked as its owner, as a second account and anonymously, with a divergence defined and an unverified session refused. Planned and run through `pipeline.plan(classes=...)` and `pipeline.run(class_runs=...)`. |
| `engine/marked_data.py` | The marked-data class: our own `arsenal-<hex>` marker placed in an account we control, then swept for where it should not appear. Refuses when the placement was not proven. |
| `engine/verification.py` | The record a report carries: the claim word (`observed`, `inferred`, `unproven`), evidence with locations and sha256, the proven/unproven split, and the acceptance test. Raw captures stay private and hashed; the redacted copy is the one that can leave. |
| `engine/container.py` | What a row is and what has to be true before it counts: the kind decided at the boundary, the proof pair attached before the gate, and the gate itself. A row whose tool kept the exchange cannot be promoted without it. |

Detail: `docs/VERIFICATION.md`, `docs/TOOL_AUDIT.md`.

### The pair, and where it is built

A finding is promoted only when the exchange that produced it travels with it. The
pair is built in `engine/container.py` from the two evidence items the tool wrote -
`request` and `response` - and attached in `_tool_payload` before the gate runs, so
both destinations (the panel's response and the run record) see the same rows.

The two halves are only accepted when they are the wire: a `request` item whose first
line is `METHOD path HTTP/1.1`, and a `response` item whose first line is
`HTTP/1.1 200`. The kinds name a role in the report, not the wire, and most tools in
this repository put a summary under `response` - a list of ids, a header count, a
location. Building a pair from a summary would put a sentence where the answer
belongs, so no pair is built and the row is not demoted for a proof its tool never
kept.

Measured on the catalogue as it stands: two tools keep both halves,
`cors_misconfig_probe` and `ssrf_fetch_probe`. Every other tool that touches a target
keeps at most one half or a summary. Those families can only get a pair from the
engine re-issuing the request, which is a second request against a target and a
decision, not a refactor; until then their findings are promoted on their evidence,
exactly as before this change.

## 3. Submission - the report, its fields, and the one POST

| File | What it answers |
| --- | --- |
| `engine/hackerone_submit.py` | Compose, dry-run and send a HackerOne report: weakness id from the programme's own list, severity, asset, the paste-ready text. `--confirm` must equal the exact title, one attempt, no retry. |
| `engine/hackerone_api.py`, `hackerone_header.py` | Programme facts from the researcher API; the header bootstrap. |
| `engine/intigriti_api.py`, `intigriti_profile.py` | The same facts from Intigriti, which publishes them as fields rather than prose. Reads only: Intigriti's researcher API has no submission endpoint, so an Intigriti report is composed here and submitted through their web form. |
| `engine/oast.py` | Out-of-band confirmation where a check needs it. |

Detail: `docs/API.md`, `docs/INTIGRITI.md`, `docs/OAST.md`.

## Tools

`data/scripts/` holds the checks themselves, one file each, all of them sharing
`data/scripts/_contract.py`: the envelope shape, the severity set, the request
counter, and the rule that a tool which cannot say what it cost does not run in a
capped plan. `build_arsenal.py` builds the catalogue from them.

A new tool ships with four things or it does not ship: a request count from the
first commit, a control in `engine/controls.py` that proves it fires, a proof
pair instead of a verdict, and a recorded sentence naming the doubt it exists to
settle.

**And it ships green.** Registering a tool pulls tests with it - the catalogue
counts, the wiring audit, the docs numbers, the suggestion planner - and those
fixes go in the same commit as the tool, not in a follow-up. Twice in one night a
tool landed with a green local run and a red main because a count somewhere else
had moved; a chunk of the suite that was not run is not a suite that passed.

**Counts are counted, not written down.** Where a test needs to know how many
tools there are, how many are canonical, or how many groups exist, it reads
`data/tools.json` and derives the number. What a test asserts is the invariant a
count was standing in for: an id is never deleted, an id is never listed twice, a
tool is in exactly one group, every canonical tool appears in the audit once, the
stats equal the rows. A literal number in a shared test is a collision queued for
the next person to add a tool.

## The lesson that cost the most to learn

**A tool's own verdict is not evidence.** `ssrf_v7` answered confidently -
"4 of 4 payload(s) completed and every response matched its control" - and it was
wrong: it compares a candidate against a control that also failed, and calls the
two equal. Nothing in its output looks broken. The only reason we know is that a
control target existed and the tool stayed silent on a page built to be found.
Read every tool result as a claim, and the control as the thing that decides
whether the claim means anything.
