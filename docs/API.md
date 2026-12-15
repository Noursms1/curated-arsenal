# API

Every JSON response uses one envelope, so a client parses the same keys for a
success, a refusal and a crash.

```json
{
  "api_version": "1",
  "scan_id": "scan_9f2c1d7a4b8e4f0d9c3a5b7e1f2d4c6a",
  "started_at": "2026-12-15T18:49:38.412Z",
  "finished_at": "2026-12-15T18:49:39.007Z",
  "duration_ms": 595,
  "tool_id": "crtsh",
  "tool_version": "1.0.0",
  "status": "ok",
  "authorization": {
    "program": "example-program",
    "program_name": "Example Program",
    "asset": "*.example.com",
    "asset_type": "wildcard",
    "source": "hackerone_api",
    "scope_stored_at": "2026-12-15T12:00:00.000Z"
  },
  "error": null,
  "result": { "stdout": "{\"subdomains\": [...]}", "exit_code": 0, "parsed": {...} },
  "meta": { "api_version": "1" }
}
```

- `status` is one of `ok`, `error`, `denied`, `timeout`.
- `scan_id`, `started_at` and `finished_at` are on every response, refusals
  included, so a refusal can be quoted and traced.
- `tool_id` and `tool_version` are `null` on routes that run no tool.
- `authorization` names the program and the exact scope entry that allowed the
  scan. It is `null` when no scope check was needed.
- Timestamps are UTC, millisecond precision, trailing `Z`.

## One language for machine fields

Keys, status values, error codes and enum values are English. Arabic stays in
human-facing text (tool descriptions, review bodies, a tool's own stdout).

Severity is a closed enum, lowercase: `unknown`, `info`, `low`, `medium`,
`high`, `critical`. The API rewrites any severity field on the way out, so a
tool that printed `"level": "🔴 خطير"` comes back as `"level": "critical"` and a
`"severity": "High"` from the CVE database comes back as `"high"`. Fields
normalised: `severity`, `level`, `risk`, `risk_level`, `risk_rating`,
`threat_level`, `criticality`, `max_severity`.

## Authentication

Every route that can start a tool needs the shared secret:

```
X-Arsenal-Key: <key>
Authorization: Bearer <key>      (either header works)
```

`ARSENAL_API_KEY` must be at least 24 characters. If it is unset or shorter,
those routes answer `503 not_configured` and run nothing: a misconfigured
deploy is closed, not open.

## Error codes

| code | HTTP | meaning |
| --- | --- | --- |
| `invalid_request` | 400 | bad body, bad argument, missing `program` |
| `invalid_target` | 400 | the target is not a hostname or IP |
| `unauthorized` | 401 | missing or wrong key |
| `scope_denied` | 403 | target not in the program's stored scope |
| `tool_not_found` | 404 | no such tool or endpoint |
| `tool_file_missing` | 404 | the registry points at a missing script |
| `rate_limited` | 429 | caller or program limit reached; `Retry-After` is set |
| `dependency_missing` | 500 | a Python package is absent; the name is in `detail.package` |
| `tool_failed` | 502 | the tool exited non-zero |
| `tool_timeout` | 504 | the tool exceeded `ARSENAL_TOOL_TIMEOUT` |
| `not_configured` | 503 | no API key, no writable scope store, or no HackerOne token |
| `internal_error` | 500 | unexpected server fault |

A refusal never repeats the key and never lists the stored scope.

## Routes

| route | auth | runs a tool |
| --- | --- | --- |
| `GET /` , `GET /tool/<id>` , `GET /download/<id>` | no | no |
| `POST /api/run_tool/<tool_id>` | yes | yes |
| `POST /api/smart_scan` | yes | yes |
| `POST /api/workflow/recon` | yes | yes |
| `POST /api/simulate/<tool_id>` | yes | local only, no network |
| `GET/POST /api/engagements`, `GET/DELETE /api/engagements/<program>` | yes | no |
| `POST /api/engagements/<program>/sync` | yes | no (one HackerOne API call) |
| `POST /api/chat/<tool_id>`, `POST /api/cve/map`, `POST /api/analyze_chains` | no | no |
| `GET /api/health`, `GET /api/tools` | no | no |

## Running a tool

```bash
curl -sS -X POST https://pct-nsm.vercel.app/api/run_tool/crtsh \
  -H "X-Arsenal-Key: $ARSENAL_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"program": "example-program", "args": ["api.example.com"]}'
```

`args` is a list of strings (a single string is split on whitespace). Any
argument that names a network target is checked against the stored scope for
`program` before the tool starts; a path argument must resolve inside the tool
sandbox. Arguments are never passed through a shell.

## Engagements

A scan must name a program, and the target must match a scope stored for that
program. Two ways to store one:

```bash
# 1. Paste the scope
curl -sS -X POST https://pct-nsm.vercel.app/api/engagements \
  -H "X-Arsenal-Key: $ARSENAL_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{
        "program": "example-program",
        "assets": ["api.example.com", "*.example.com"],
        "out_of_scope": ["blog.example.com"],
        "rate_limit_per_minute": 4
      }'

# 2. Pull it from the HackerOne API (needs a token in the environment)
curl -sS -X POST https://pct-nsm.vercel.app/api/engagements/example-program/sync \
  -H "X-Arsenal-Key: $ARSENAL_API_KEY"
```

Scope entries are `exact` (`api.example.com`), `wildcard` (`*.example.com`, at
least one extra label, apex excluded) or `cidr` (`198.51.100.0/24`). A parent
domain entry does not authorise its subdomains. `out_of_scope` entries always
win.

An automatic pull is refused with `429` if the stored scope is younger than
`ARSENAL_ENGAGEMENT_REFRESH_SECONDS` (default one hour), so the endpoint cannot
be used to hammer the HackerOne API.

## Health

`GET /api/health` reports whether the key is configured, how many engagements
are stored, whether the HackerOne token is present, the rate limit and the tool
timeout. It reports counts only: no key, no token, no scope values.
