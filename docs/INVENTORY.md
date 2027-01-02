# What this repository contains

The front page sells one thing: a proof pack for one Android build. This page is the
inventory behind it - the tools, the registry, the gates, the deploy and the tests - so
that a reader who wants the catalogue can find it without the catalogue becoming the
offer.

Every count on this page is computed, not stated here: `docs/NUMBERS.md` holds each number
with the predicate that defines it and the file it comes from, `engine/tally.py` computes
them from the rows, and `tests/test_docs_numbers.py` fails when a sentence in this
repository states a number the rows do not agree with.

## The catalogue

- `data/tools.json` is the registry. It carries every id the app knows, including the
  retired ones: a retired id is not deleted, it keeps its file and its review, and it
  resolves to the tool that replaced it.
- `data/scripts/` holds the tools themselves, one script per tool. A file whose name
  starts with an underscore is a shared module, not a tool (they are named in the README).
- `data/reviews/` holds one review per id: what the tool does, what it needs, and how it
  was verified.
- `docs/TOOL-MATRIX.md` lists every live tool with the status it earned by running, and
  its summary table is computed from its own rows.
- `docs/TOOL_CONSOLIDATION.md` says why each canonical tool is the one that kept the job.
- `docs/WIRING-AUDIT.md` is generated from the registry and says which tools a planner
  routes to and which are blocked, with the reason recorded rather than dropped.

A tool's status (`works`, `needs_credential`, `needs_network`, `broken`, `untested`) is
earned by running it against a local target (`scripts/verify_tools.py`, see
`docs/VERIFICATION.md`). That status says the tool starts and returns a report. It says
nothing about whether the tool detects anything, which is a different measurement and is in
`docs/BENCHMARK.md`.

## The gates on anything that runs

Three gates stand in front of every route that starts a tool: a per-caller key checked
against committed hashes, a rate limit, and the program scope. Scope is
`verified_hackerone` when the request carries HackerOne API credentials and the server
reads the program's scope live, `verified` when a scope file is committed for that program,
and `attested` only when the caller opts in to that weaker path. The response always says
which, and every run is written to a run record (`docs/SECURITY.md`).

- Tool source is not served to visitors: the tool page shows the review, and the download
  route needs the API key.
- An optional `HackerOne: <handle>` header is sent on every outbound request a tool makes,
  per request or from the deployment config.
- A settings panel holds the Arsenal key and the HackerOne API pair in the browser's
  `sessionStorage` and sends them per request; they are never stored server-side. Saving
  checks the credential and says so.
- A pre-scan compliance brief quotes what a program's policy says about automated scanning,
  request rate, the testing window and required identification, with the matched phrase
  behind every line. A point the policy does not address reads "not stated", and a policy
  that could not be read says so instead of showing a clean card. The card reports; it never
  grants permission.
- A program profile exists for the programs one set of patterns misreads, with the quote for
  every field, and a profile whose quote no longer appears in the live policy is marked
  stale rather than standing in for a policy that changed.
- A public request-access form and an admin view for the owner: a request is recorded and
  issues nothing, an approval creates a caller and shows its key once (`docs/ACCESS.md`).

## The enforcement layer

`engine/verdict.py` decides what a run was worth - a finding, a broken check, or a
`cannot_determine` with a named reason - and `docs/VERDICTS.md` says why the last one is
never folded into a clean result. `engine/class_library.py` holds the classes a finding may
claim and `engine/class_filter.py` checks a tool's declaration against them
(`docs/CLASS-LIBRARY.md`). `data/invariants.json` records the behaviours this repository has
proven, `engine/invariant_checks.py` holds the checks behind each lock, and
`docs/INVARIANTS.md` is generated from that file so the document and the gate cannot drift
apart. The trap layer sits beside it: `engine/trap_policy.py` gates a record before a trap is
planted, `engine/trap.py` keeps the register, and `engine/trap_trace.py` writes and verifies
the trace a touch produces (`docs/TRAPS.md`).

## The pack

A pack is assembled from a build, a policy and the evidence a customer sends. What it may
say is bounded by the proof stage (`docs/PROOF.md`): detection is a candidate, impact is the
finding, and a claim that carries one and not the other is recorded as `cannot_prove` with
the reason. Around that, `engine/artefacts.py` receives supplied files, hashes them and never
opens them at intake; `engine/identity.py` reads a stored copy as its own step under its own
caps; `engine/mobile_proof.py` holds the mobile proof bounds a program's policy imposes;
`engine/ai_assistance.py` records what AI did and what validated the result; and
`engine/redact.py` is the redaction log a pack carries.

The public way in is `/pilot`: a request that takes no file, with its reasons in
`docs/PILOT.md`, and the receipt for the transfer that follows in `docs/RECEIPT.md`.

`/sample` renders `cases/proof-pack-sample/out/proof-pack.md` on every request, and says which
case it is showing and when that pack was produced. No rendered pack is committed as HTML: a
snapshot keeps the old words after the pack changes, and the page would then be a claim about
the pack that is not the pack. A pack file that is missing, unreadable, or that does not state
its case and its production time renders a visible "the sample is unavailable" state with the
reason, rather than an empty page or a 500.

## Deploy (Vercel)

`vercel.json` builds `app.py` as one function. Set these in Project Settings -> Environment
Variables for **Production and Preview**, then redeploy:

| variable | purpose |
| --- | --- |
| `ARSENAL_RATE_LIMIT_PER_MINUTE` | per-caller limit, default 12 |
| `ARSENAL_TOOL_TIMEOUT` | seconds per tool run, default 60 |
| `ARSENAL_WORK_DIR` | sandbox directory for tool runs |
| `ARSENAL_HACKERONE_HANDLE` | your HackerOne username, so tools send the `HackerOne` header programs ask for |
| `ARSENAL_HACKERONE_CACHE_SECONDS` | how long a program scope pulled from the HackerOne API is reused, default 300 |
| `ARSENAL_ADMIN_SECRET` | the admin view's only credential, at least 32 characters; unset leaves the admin view off |
| `ARSENAL_STATE_URL` / `ARSENAL_STATE_TOKEN` | Redis REST store for callers, plans, suspensions, access requests and pilot requests (`UPSTASH_REDIS_REST_*` and `KV_REST_API_*` are read too) |
| `ARSENAL_STATE_PATH` | JSON state file when no store is configured; fine locally, read-only on a deploy |
| `ARSENAL_PACKAGE_MAX_BYTES` | largest package the run route accepts |

With no active key in `config/api_keys.json` the tool API answers `503` and runs nothing.
Issue one with `python scripts/add_key.py --label <name>`, commit the resulting hash, and
redeploy.

## Tests

```bash
python -m pytest -q              # full suite, including a smoke test per tool
python scripts/audit_imports.py --check   # every third-party import is declared
```

The smoke tests are hermetic: a dead proxy is forced into each tool's environment, so
nothing reaches a third party, and no test scans anything. That holds because a smoke run
only asks each tool for `--help`. The status refresh in `scripts/verify_tools.py` has a
different boundary and `docs/VERIFICATION.md` states it in full.

## Layout

```
app.py                 routes, envelope, gates
engine/contract.py     the response envelope and canonical enums
engine/registry.py     data/tools.json, versions, deprecation aliases
engine/tally.py        every count the project states, computed from its rows
engine/verdict.py      what a run was worth, and what a silent check may not claim
engine/proof_pack.py   the pack: three verdicts, seven tags, and the refusal to overstate
engine/pilot.py        the public way in: a request that carries no file
engine/receipt.py      the receipt for files that changed hands, and its states
engine/runner.py       the only place a tool subprocess starts
engine/recon.py        the recon chain, one report per target
engine/access.py       callers, plans, suspensions and access requests
data/scripts/          the tools (_contract.py is a shared module, not a tool)
data/reviews/          their reviews
skills/re/             the reverse-engineering layer: one capability per directory
tests/                 contract, scope, security, pilot, receipt, registry and smoke tests
docs/                  API, SECURITY, VERDICTS, PROOF, PILOT, RECEIPT, NUMBERS, and the rest
```
