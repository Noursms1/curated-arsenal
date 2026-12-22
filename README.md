# Curated Arsenal

A showroom for AI-generated security tools: a Flask app that lists the tools,
shows each one's source and review, and runs a tool against a target that an
authorised bug-bounty program scope allows.

## What this project holds itself to

Execution is not correctness.
Detection is not proof.
Confidence is not evidence.
Absence of evidence is not evidence of absence.
A silent tool is not a clean target.

Each line was earned from a defect found in this repository, not adopted from a
style guide, and each is enforced by a test named after it
(`tests/test_contract_principles.py`). **Breaking the contract breaks the build**:
CI runs the suite on every push and pull request. The fifth costs the most to hold: a tool's silence is only worth
reading when it recorded that it ran, which is why every attempt carries its
request count and its wire pair, and why a check that never fired says so instead
of reporting a clean target.

Released under the MIT licence. See [LICENSE](LICENSE).

- **169 ids in the registry** (`data/tools.json`), each with a review in
  `data/reviews` that states what it does, what it needs, and how it was
  verified. **88 ids are live tools** and **81 ids are retired aliases**: a
  retired id is not deleted, it keeps its file and its review, and it resolves
  to the tool that replaced it. That is why the registry carries more ids than
  the page shows, and `docs/NUMBERS.md` defines both numbers and computes each
  from the file
- **166 scripts** in `data/scripts` are tools, plus **5 modules** whose names
  start with an underscore (`_contract.py` is the report shape, not a tool). The
  registry holds 169 ids over 166 scripts because three scripts back two ids each
- **18 functional groups**, consolidated to one canonical tool per job, so an old
  id still resolves and a saved link still runs the tool that replaced it
  (`aliased_from` says so in the run record, and the tool page explains the
  swap). No merge candidates are left open; the tools that stayed canonical
  because they do something their neighbour does not are listed with the reason
  in `docs/TOOL_CONSOLIDATION.md`
- One JSON envelope for every API response, with `scan_id`, timestamps, tool id
  and version, and one canonical severity enum (see `docs/API.md`)
- Three gates on every route that runs a tool: a per-caller key checked
  against committed hashes, a rate limit, and the program scope. Scope is
  `verified_hackerone` when the request carries HackerOne API credentials and
  the server reads the program's scope live, `verified` when a scope file is
  committed for that program, and `attested` only when the caller opts in to
  that weaker path. The response always says which, and every run is written to
  a run record (see `docs/SECURITY.md`)
- Tool source is not served to visitors: the tool page shows the review, and
  the download route needs the API key
- Optional `HackerOne: <handle>` header on every outbound request a tool makes,
  per request or from the deployment config
- A settings panel on the site for the Arsenal key and the HackerOne API
  username and token, kept in the browser's `sessionStorage` and sent with each
  scan so the server can check the real scope; they are never stored
  server-side. Saving checks the credential and says so: the key against
  `/api/whoami`, the HackerOne pair against HackerOne's own identity endpoint,
  with a green or red state that survives a reload
- Every tool carries a verified status - `works`, `needs_credential`,
  `needs_network`, `broken` or `untested` - earned by running it against a local
  target (`scripts/verify_tools.py`, see `docs/VERIFICATION.md`). That status says
  the tool starts and returns a report. It says nothing about whether the tool
  detects anything, which is a different measurement and is in `docs/BENCHMARK.md`
- A pre-scan compliance brief: selecting a program shows a short card of what
  its policy states about automated scanning, request rate, testing window,
  required identification (a User-Agent, a researcher alias), the classes of
  report it closes and its other hard requirements. Every line quotes the
  program's own words with the matched phrase behind it, a point the policy does
  not address reads "not stated", and a policy that could not be read says so
  instead of showing a clean card. Patterns live in `config/program_brief.json`.
  The card reports; it never grants permission
- A program profile for the programs whose policy one set of patterns misreads:
  `config/program_profiles.json` holds a reading of each one with the quote for
  every field - automation posture, required identification, request rate,
  testing window, fixed-payout categories and amounts, the grey areas the
  program explicitly allows, asset families and the rules that cross them, and
  the ineligible classes. The card shows each field with its quote and the
  section it came from, the run gate consults the profile before the generic
  rules, and a profile quote that no longer appears in the live policy marks the
  profile stale instead of quietly standing in for a policy that changed
- A recon chain that works on an edge-fronted target: subdomains from several
  certificate-transparency and host-index sources, A/AAAA/CNAME/MX/TXT/NS with
  the CDN or WAF named, candidate endpoints pulled from the HTML and the
  JavaScript bundles with the file each came from, technology with the version
  when it is disclosed, and the ASN behind each address. Every source reports
  one of four states - answered, empty, blocked, could not ask - so a step
  never shows a clean zero for a question no provider answered (see
  `docs/RECON.md`)
- A "what to test" map that names, from the program's asset types and what the
  recon found, which registered tools can say anything about this target and
  why the rest cannot: a port scan of a Cloudflare address reports on Cloudflare
- A smoke test per tool plus the contract, scope and security tests, run in CI
- The enforcement layer is visible at the door, not only in the code. `engine/verdict.py`
  decides what a run was worth - a finding, a broken check, or a `cannot_determine`
  with a named reason - and `docs/VERDICTS.md` says why the last one is never folded
  into a clean result. `engine/class_library.py` holds the classes a finding may
  claim and `engine/class_filter.py` checks a tool's declaration against them, with
  the argument in `docs/CLASS-LIBRARY.md`. `data/invariants.json` records the
  behaviours this repository has proven, `engine/invariant_checks.py` holds the
  checks behind each lock and can be fed a tampered record to show that it refuses
  one, and `docs/INVARIANTS.md` is generated from that file so the document and the
  gate cannot drift apart
- A public request-access form and an admin view for the owner: a request is
  recorded and issues nothing, an approval creates a caller and shows its key
  once, and a caller can be moved between plans or suspended with effect on its
  next request (see `docs/ACCESS.md`)

## State, from the artefacts

Counts live in generated tables, and nowhere else. `docs/NUMBERS.md` computes every number the
project states from the rows it is about, with the predicate that defines each set written
beside it; `docs/TOOL-MATRIX.md` computes its summary from its own rows, and
`docs/WIRING-AUDIT.md` and the mirror table in `docs/HUNT-STATE.md` are generated by scripts
from the registry and the case files, and `/api/counts` serves the same table, so a page reads
the number a sentence is checked against rather than a second copy of it. `tests/test_docs_numbers.py` fails when a sentence states
a number the rows do not agree with, naming the sentence and both values, and when a generated
document is stale. A sentence that records a measurement taken earlier names the commit it
measured, and the test checks the number against what the rows said at that commit. The
sentences that still carry a number are listed in `docs/.prose-counts-baseline.txt`, each with
the count it states; that list may only shrink, and the test fails if it grows or if an entry
is fixed without being removed.

- **The canonical tools are green**: each fires on a control built to contain the
  condition it looks for, and carries the wire pair that proves it. The status counts,
  including every `cannot_determine` and its reason, are in the summary table of
  `docs/TOOL-MATRIX.md`, which is computed from the rows below it.
- **The reachable ones are counted in `docs/WIRING-AUDIT.md`, generated from the registry**: the what-to-test map, the
  target-type planner or the surface planner routes to them. 1 is retired in
  favour of the tool that does its job, 1 is a manual utility that takes no
  target, and **2 are blocked** on a credential or a service the run does not
  have, with the reason recorded rather than dropped (`docs/TOOL-WIRING.md`).
- **The benchmark**, measured 2026-12-20 at `9578509` on dataset `controls-v2`:
  **16 true positives, 0 false negatives, 9 true negatives, 1 false positive.**
  Precision **0.941 over 17 samples**, recall **1.000 over 16 samples**, and
  **1 error in 10 negatives** - which is a count, not a rate: the 95% upper bound
  on the error rate from 10 samples is about 26%, and one negative per capability
  estimates nothing about that capability (`docs/BENCHMARK.md`).
- **`cannot_determine` is a verdict, not a gap.** It is what the run says when a
  tool could not answer: no request was made, the target refused, a credential
  was missing, or the check has no control. It is never folded into a clean
  count, because a tool that cannot answer is not a tool that answered correctly.

## Limits

Two of these are weaknesses, not choices, and they are written here rather than
left for a reader to discover:

- **Isolation is weaker than it should be.** A tool runs under a timeout, in a
  private working directory, with its arguments checked against a sandbox - but
  on public hosting that is not the same as a container per run with no network
  but the target's. A tool that is malicious, or one that is merely badly written,
  is bounded in time and arguments, not in reach. This is a known limit and not an
  oversight: a container per run needs a different host surface, so it is a project
  of its own rather than a change to this one.

  One tool now has that surface. `security_lab` runs six read-only readers in a
  container per run - one read-only bind mount, no network, a read-only root,
  every capability dropped, no new privileges, a memory limit, a pids limit and a
  wall clock - and needs a host with a Docker daemon and the image from
  `docker/security-lab/` on it. Everything else in the catalogue still runs as
  described above: the boundary is the six readers' own, not the catalogue's.
  `docs/SECURITY-LAB.md` says what is proven and what is not.
- **The `attested` scope path records a claim, not permission.** When a caller
  opts into it, the server writes down what they said about authorisation; it does
  not verify it against the program. The response always names which scope path
  was used, so the weaker one is visible in the record rather than indistinguishable
  from `verified_hackerone`.

## Run it locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python scripts/add_key.py --label nour-laptop   # prints your key once
python app.py                                   # http://127.0.0.1:5000
```

The browsing pages work without a key. Anything that runs a tool needs one, and
needs to say which program it is scanning under. Send your HackerOne API
credentials and the app checks the program's real scope before the tool starts:

```bash
curl -sS -X POST http://127.0.0.1:5000/api/run_tool/crtsh \
  -H "X-Arsenal-Key: $ARSENAL_KEY" \
  -H "X-HackerOne-Username: $HACKERONE_API_USERNAME" \
  -H "X-HackerOne-Token: $HACKERONE_API_TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"program": "example-program", "args": ["api.example.com"]}'
```

That scan is recorded as `verified_hackerone`. On the site, put the same two
values in the settings panel and every scan from that tab carries them; they
live in `sessionStorage` and are gone when the tab closes. HackerOne's API only
returns the scope of programs your account has joined, so a program you are not
a member of answers `502` `upstream_unavailable` rather than a scope.

Two other paths, for when you do not want a live call:

- commit `data/engagements/example-program.json` and the same request is
  recorded as `verified`, checked against that file
- send `"scope_entry": "*.example.com"` with `"allow_attested": true` and the
  run is recorded as `attested`: a record of your declaration, not a check of
  it. Without credentials, a committed file or that flag, the request is
  refused with `403` `hackerone_credentials_required`

To build a scope file from HackerOne:

```bash
export HACKERONE_API_USERNAME=... HACKERONE_API_TOKEN=...
python scripts/sync_scope.py example-program
```

## Access: requests, callers, plans

`/request-access` is public: it records a request and issues nothing. `/admin`
is the owner's view, and its only credential is `ARSENAL_ADMIN_SECRET`. From it
you approve a request (which creates a caller and shows its key once), move a
caller between plans, or suspend one, and a suspension is in force on that
caller's next request rather than at the next deploy.

Caller keys still come from hashes in `config/api_keys.json`, and program scopes
are still committed JSON. What changes at runtime, including approved callers
and the requests waiting for a decision, lives in a small state document outside
the deployment, because a serverless filesystem is read-only. `docs/ACCESS.md`
has the whole model, including what happens when that store cannot be read.

## Deploy (Vercel)

Set these in Project Settings -> Environment Variables for **Production and
Preview**, then redeploy:

Two variables matter beyond tuning: `ARSENAL_ADMIN_SECRET`, which is the admin
view's only credential and is never committed, and the store pair below, without
which the admin view can read but cannot save (the deployment filesystem is
read-only). Program scopes and the baseline key hashes stay committed files:

| variable | purpose |
| --- | --- |
| `ARSENAL_RATE_LIMIT_PER_MINUTE` | per-caller limit, default 12 |
| `ARSENAL_TOOL_TIMEOUT` | seconds per tool run, default 60 |
| `ARSENAL_WORK_DIR` | sandbox directory for tool runs |
| `ARSENAL_HACKERONE_HANDLE` | your HackerOne username, so tools send the `HackerOne` header programs ask for |
| `ARSENAL_HACKERONE_CACHE_SECONDS` | how long a program scope pulled from the HackerOne API is reused, default 300 |
| `ARSENAL_ADMIN_SECRET` | the admin view's only credential, at least 32 characters; unset leaves the admin view off |
| `ARSENAL_STATE_URL` / `ARSENAL_STATE_TOKEN` | Redis REST store for callers, plans, suspensions and requests (`UPSTASH_REDIS_REST_*` and `KV_REST_API_*` are read too) |
| `ARSENAL_STATE_PATH` | JSON state file when no store is configured; fine locally, read-only on a deploy |

With no active key in `config/api_keys.json` the tool API answers `503` and
runs nothing. Issue one with `python scripts/add_key.py --label <name>`, commit
the resulting hash, and redeploy.

## Tests

```bash
python -m pytest -q              # full suite, including a smoke test per tool
python scripts/audit_imports.py --check   # every third-party import is declared
```

The smoke tests are hermetic: a dead proxy is forced into each tool's
environment, so nothing reaches a third party, and no test scans anything. That
holds because a smoke run only asks each tool for `--help`.

The status refresh in `scripts/verify_tools.py` is a different run and has a
different boundary. It starts each tool for real against a loopback target, and
it points every target in `data/tool_tests.json` at this machine. A dead proxy
contains any tool that reaches the network through `requests`, which is most of
them; it does not contain a tool that opens a raw socket or a TLS session of its
own, and it does not stop the system resolver answering a name. Those tools are
therefore given the loopback address in their test spec rather than a public
name. `docs/VERIFICATION.md` states the boundary in full.

## Layout

```
app.py                 routes, envelope, gates
engine/contract.py     the response envelope and canonical enums
engine/registry.py     data/tools.json, versions, deprecation aliases
engine/tally.py       every count the project states, computed from its rows
engine/verdict.py      what a run was worth, and what a silent check may not claim
engine/class_library.py the classes a finding may claim, mapped to a published taxonomy
engine/class_filter.py which classes a tool's declaration lets it claim, and why
engine/engagements.py  one stored scope per HackerOne program
engine/hackerone_api.py program scope from the HackerOne API, with a short cache
engine/scope.py        target parsing and scope matching
engine/security.py     API key, rate limits, route decorators
engine/runner.py       the only place a tool subprocess starts
engine/recon.py        the recon chain, one report per target
engine/sources/        the recon sources: ct, dns_intel, endpoints, fingerprint, asn
engine/keys.py         per-caller key hashes (config/api_keys.json)
engine/access.py       callers, plans, suspensions and access requests
engine/plans.py        the plans a caller may be on (config/plans.json)
engine/entitlement.py  what the subscription sells, and what stays free
engine/platform_profile.py  the platform as a refusal dimension (config/platform_profiles.json)
engine/ai_assistance.py  what the run record says about AI use, and what it refuses to assume
engine/settlement.py   what a confirmed settlement settles for, and what refuses it
data/scripts/          the tools (_contract.py is a shared module, not a tool)
data/reviews/          their reviews
data/engagements/      one committed scope file per program (empty by default)
skills/re/             the reverse-engineering layer: one capability per directory
engine/skills.py       loads those skills and checks them against the registry and the tests
tests/                 contract, scope, security, registry, smoke tests
data/invariants.json   the behaviours that are locked, and the gate that keeps them
docs/                  API.md, INTIGRITI.md, SECURITY.md, DEPENDENCIES.md, TOOL_CONSOLIDATION.md,
                       VERDICTS.md, CLASS-LIBRARY.md, INVARIANTS.md (generated from
                       data/invariants.json), NUMBERS.md (generated: every count, its
                       predicate, its value)
```

### The skill layer in `skills/re`

A skill is not a document about a capability. It is a binding between one
capability, one registered tool, one exact command and one test that fails when
the tool's claim stops being true, and `engine/skills.py` refuses a skill whose
tool, command, proving test or documented refusal classes have drifted. Read
`docs/REVERSE-ENGINEERING.md` for the order and why it is that order, and
`/api/skills` for the layer as the app serves it.

### Shared modules in `data/scripts`

A file in `data/scripts` whose name starts with an underscore is a module the
tools import, not a tool: it has no entry point, the registry does not expect an
entry for it, and the catalogue, registry and smoke tests skip it. Each of the
five is named here, so a reader never has to count them:

- `_contract.py` holds the report shape every tool builds - a title, a severity,
  what was checked, the evidence, capped excerpts, `diagnostics` for the checks
  that did not run, and `not_checked` for a run that could not happen - so a tool
  inherits one shape instead of inventing its own
- `_jsref.py` reads a JavaScript bundle without running it: literals, functions,
  references, which the reverse-engineering tools share
- `_apk_package.py` is the one reading of an APK the Android surface tools share
- `_api_spec.py` turns an API definition into coverage
- `_tls.py` verifies certificates for the tools that speak TLS

Add a helper to the module it belongs to rather than a new module, and keep the
underscore convention if you ever need another.

## License

MIT, copyright (c) 2026 Nour Omar. The full text is in [LICENSE](LICENSE).
Tools are for testing assets you are authorised to test.
