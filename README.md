# Curated Arsenal

A showroom for AI-generated security tools: a Flask app that lists the tools,
shows each one's source and review, and runs a tool against a target that an
authorised bug-bounty program scope allows.

- 144 Python tools in `data/scripts`, each with a review in `data/reviews`
- 12 functional groups, with duplicates merged or flagged (see
  `docs/TOOL_CONSOLIDATION.md`)
- One JSON envelope for every API response, with `scan_id`, timestamps, tool id
  and version, and one canonical severity enum (see `docs/API.md`)
- Three gates on every route that runs a tool: a per-caller key checked
  against committed hashes, a rate limit, and the HackerOne scope the caller
  names. Scope is `verified` when a scope file is committed for that program
  and `attested` by the caller when it is not; the response always says which,
  and every run is written to a run record (see `docs/SECURITY.md`)
- Tool source is not served to visitors: the tool page shows the review, and
  the download route needs the API key
- Optional `HackerOne: <handle>` header on every outbound request a tool makes,
  per request or from the deployment config
- A smoke test per tool plus the contract, scope and security tests, run in CI

## Run it locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python scripts/add_key.py --label nour-laptop   # prints your key once
python app.py                                   # http://127.0.0.1:5000
```

The browsing pages work without a key. Anything that runs a tool needs one, and
needs to say which program and which in-scope entry it is scanning under:

```bash
curl -sS -X POST http://127.0.0.1:5000/api/run_tool/crtsh \
  -H "X-Arsenal-Key: $ARSENAL_KEY" -H 'Content-Type: application/json' \
  -d '{"program": "example-program", "scope_entry": "*.example.com",
       "args": ["api.example.com"]}'
```

That works for any program without a file to maintain: the scan is recorded as
`attested`, meaning the app checked the target against your declaration and
recorded it, not against the program's published policy. Commit
`data/engagements/example-program.json` for a program you want hard-enforced and
the same request is recorded as `verified` instead. To build that file from
HackerOne:

```bash
export HACKERONE_API_USERNAME=... HACKERONE_API_TOKEN=...
python scripts/sync_scope.py example-program
```

## Deploy (Vercel)

Set these in Project Settings -> Environment Variables for **Production and
Preview**, then redeploy:

No secrets go in the deployment environment. Callers are authenticated against
the hashes committed in `config/api_keys.json`, and program scopes are committed
under `data/engagements/`. Both are files, so a deploy needs no environment
variables at all; the optional ones only tune limits:

| variable | purpose |
| --- | --- |
| `ARSENAL_RATE_LIMIT_PER_MINUTE` | per-caller limit, default 12 |
| `ARSENAL_TOOL_TIMEOUT` | seconds per tool run, default 60 |
| `ARSENAL_WORK_DIR` | sandbox directory for tool runs |
| `ARSENAL_HACKERONE_HANDLE` | your HackerOne username, so tools send the `HackerOne` header programs ask for |

With no active key in `config/api_keys.json` the tool API answers `503` and
runs nothing. Issue one with `python scripts/add_key.py --label <name>`, commit
the resulting hash, and redeploy.

## Tests

```bash
python -m pytest -q              # full suite, including a smoke test per tool
python scripts/audit_imports.py --check   # every third-party import is declared
```

The smoke tests are hermetic: a dead proxy is forced into each tool's
environment, so nothing reaches a third party, and no test scans anything.

## Layout

```
app.py                 routes, envelope, gates
engine/contract.py     the response envelope and canonical enums
engine/registry.py     data/tools.json, versions, deprecation aliases
engine/engagements.py  one stored scope per HackerOne program
engine/scope.py        target parsing and scope matching
engine/security.py     API key, rate limits, route decorators
engine/runner.py       the only place a tool subprocess starts
engine/keys.py         per-caller key hashes (config/api_keys.json)
data/scripts/          the tools
data/reviews/          their reviews
data/engagements/      one committed scope file per program (empty by default)
tests/                 contract, scope, security, registry, smoke tests
docs/                  API.md, SECURITY.md, DEPENDENCIES.md, TOOL_CONSOLIDATION.md
```

## License

Private project. Tools are for testing assets you are authorised to test.
