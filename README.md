# Curated Arsenal

A showroom for AI-generated security tools: a Flask app that lists the tools,
shows each one's source and review, and runs a tool against a target that an
authorised bug-bounty program scope allows.

- 144 Python tools in `data/scripts`, each with a review in `data/reviews`
- 12 functional groups, with duplicates merged or flagged (see
  `docs/TOOL_CONSOLIDATION.md`)
- One JSON envelope for every API response, with `scan_id`, timestamps, tool id
  and version, and one canonical severity enum (see `docs/API.md`)
- Three gates on every route that runs a tool: shared secret, rate limit, and
  the stored scope of the HackerOne program the caller names (see
  `docs/SECURITY.md`)
- A smoke test per tool plus the contract, scope and security tests, run in CI

## Run it locally

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env          # then set ARSENAL_API_KEY to 32+ random characters
export $(grep -v '^#' .env | xargs)
python app.py                 # http://127.0.0.1:5000
```

The browsing pages work without a key. Anything that runs a tool needs one, and
needs a stored engagement scope, because nothing is authorised by default:

```bash
curl -sS -X POST http://127.0.0.1:5000/api/engagements \
  -H "X-Arsenal-Key: $ARSENAL_API_KEY" -H 'Content-Type: application/json' \
  -d '{"program": "example-program", "assets": ["api.example.com", "*.example.com"]}'
```

Then name that program on every scan:

```bash
curl -sS -X POST http://127.0.0.1:5000/api/run_tool/crtsh \
  -H "X-Arsenal-Key: $ARSENAL_API_KEY" -H 'Content-Type: application/json' \
  -d '{"program": "example-program", "args": ["api.example.com"]}'
```

## Deploy (Vercel)

Set these in Project Settings -> Environment Variables for **Production and
Preview**, then redeploy:

| variable | required | purpose |
| --- | --- | --- |
| `ARSENAL_API_KEY` | yes | shared secret; at least 24 characters |
| `ARSENAL_ENGAGEMENTS_DIR` | recommended | a writable path, e.g. `/tmp/arsenal-engagements`; the repo tree is read-only there |
| `ARSENAL_RATE_LIMIT_PER_MINUTE` | no | per-caller limit, default 12 |
| `ARSENAL_TOOL_TIMEOUT` | no | seconds per tool run, default 60 |
| `HACKERONE_API_USERNAME`, `HACKERONE_API_TOKEN` | optional | enables pulling a program's scope instead of pasting it |

With no `ARSENAL_API_KEY` the tool API answers `503` and runs nothing.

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
engine/hackerone.py    optional scope pulls with a token from the environment
data/scripts/          the tools
data/reviews/          their reviews
data/engagements/      stored program scopes (empty by default)
tests/                 contract, scope, security, registry, smoke tests
docs/                  API.md, SECURITY.md, DEPENDENCIES.md, TOOL_CONSOLIDATION.md
```

## License

Private project. Tools are for testing assets you are authorised to test.
