# Security model

The deployment was an open scanning service: every route that ran a tool
accepted any target from anyone, with no authentication, no scope check and no
rate limit. This is what replaced that, and what it still does not do.

## What a request must clear

1. **Shared secret.** `X-Arsenal-Key` or `Authorization: Bearer`. Compared with
   `hmac.compare_digest`. If `ARSENAL_API_KEY` is missing or shorter than 24
   characters the route answers `503` and starts nothing.
2. **Rate limit.** Per caller, per minute (`ARSENAL_RATE_LIMIT_PER_MINUTE`,
   default 12), and then per program using that program's own limit from the
   stored engagement (default 6). `429` carries `Retry-After`.
3. **Scope.** The caller names a HackerOne program; the target must match an
   entry stored for that program. Checked before any process starts.

Denials say what happened, not what would have been allowed: no key echo, no
allowlist listing, no program enumeration. `GET /api/health` reports counts
only.

## Scope semantics

| entry | matches | does not match |
| --- | --- | --- |
| `api.example.com` (exact) | that host only | `x.api.example.com`, `example.com` |
| `*.example.com` (wildcard) | any host with at least one extra label | `example.com` |
| `198.51.100.0/24` (cidr) | addresses in the range | anything else |

`out_of_scope` is checked first and wins. A program with no stored scope
authorises nothing; an unreadable scope file authorises nothing; a program the
caller has not stored authorises nothing.

## What a tool process gets

`engine/runner.py` is the only place a subprocess starts:

- the script must resolve inside `data/scripts` (registry traversal is refused)
- argv is a list, never a shell string: at most 32 tokens, 512 characters
  each, no control characters
- a path-like argument must resolve inside the sandbox directory
  (`ARSENAL_WORK_DIR`), so a tool cannot be pointed at `/etc/passwd`
- cwd is the sandbox, so a tool that writes files does not touch the repository
- the environment is built from scratch: `PATH`, `HOME`, `TMPDIR`, locale,
  `PYTHONIOENCODING`. The server's environment, including the API key and the
  HackerOne token, never reaches a child
- a wall-clock timeout (`ARSENAL_TOOL_TIMEOUT`, default 60s, capped at 300s),
  and stdout/stderr capped at 128 KiB each
- absolute server paths in the output are replaced with `<server>`

## What it does not do

Be clear about the boundary:

- **No CPU or memory cgroup.** A tool that spins still burns the instance for
  up to the timeout.
- **No filesystem namespace.** A tool runs as the same user and can read what
  that user can read. The sandbox limits where arguments may point; it is not a
  container.
- **No egress control.** A tool that decides to call out will. The scope
  allowlist decides which targets are authorised, not which packets are
  possible. Put the deployment behind an egress proxy if that matters.
- **Rate limit state is per process.** On serverless instances each instance
  counts separately, so the limit is a guard rail, not a fleet-wide quota.
- **The HackerOne scope is only as good as the stored copy.** If a program
  changes its scope, re-pull it.

## The HackerOne token

Optional. Read at run time from the environment:

```
HACKERONE_API_USERNAME=<token identifier>
HACKERONE_API_TOKEN=<token value>
HACKERONE_API_TOKEN_FILE=/path/outside/the/repo   (alternative to the value)
```

- never accepted in a request body
- a token file inside the repository is refused
- never logged: the module logs nothing, and error messages carry no token and
  no request detail
- if it is absent the sync route answers `503` naming the two variables to set,
  so the fix is obvious without reading the code

Rotate by replacing the environment values and redeploying.

## The key

`ARSENAL_API_KEY` lives in the deployment's environment (Vercel: Project
Settings -> Environment Variables, Production and Preview). Anyone holding it
can scan any target in any stored scope, so treat it as the scanning
credential it is: rotate it if it leaks, and give it 32+ random characters.
`.env.example` shows the shape; no real value belongs in the repository, and CI
greps for key-shaped strings in tracked files.

## Known gaps in the codebase this work did not change

- `engine/tool_simulator.py` used to run real requests against
  `scanme.nmap.org`, `testphp.vulnweb.com` and `httpbin.org` on every
  simulation. Those targets are gone from the default set; the live list is
  behind `ARSENAL_SIMULATE_LIVE=1`.
- The `/api/simulate` route no longer writes `data/tools.json`. It used to, on
  a filesystem that is read-only in production.
- Several tools print `verify=False` on TLS requests. That is their own
  behaviour and was left alone; it is a finding for the reviews, not something
  a wrapper can fix safely.
