# Security model

The deployment was an open scanning service: every route that ran a tool
accepted any target from anyone, with no authentication, no scope check and no
rate limit. This is what replaced that, and what it still does not do.

## What a request must clear

1. **Per-caller key.** `X-Arsenal-Key` or `Authorization: Bearer`. The app
   hashes what was presented with sha256 and looks the digest up in
   `config/api_keys.json`, which holds only hashes. An unknown key, a revoked
   key and a key shorter than 24 characters are all refused. If the file is
   missing, unreadable or holds no active key, the route answers `503` and
   starts nothing.
2. **Rate limit.** Per caller, per minute (`ARSENAL_RATE_LIMIT_PER_MINUTE`,
   default 12), and then per program using that program's own limit from the
   stored engagement (default 6). `429` carries `Retry-After`.
3. **Scope.** The caller names a HackerOne program and the in-scope entry it is
   scanning under; the target must match that entry. Checked before any process
   starts, and the response says whether the entry was verified against a
   committed scope file or only attested by the caller.

Denials say what happened, not what would have been allowed: no key echo, no
allowlist listing, no program enumeration. `GET /api/health` reports counts
only.

## Keys

`config/api_keys.json` maps a label to a sha256 hash, a creation date and a
`revoked` flag. Only hashes are committed, so the repository cannot be used to
authenticate. Revoking one caller is `python scripts/add_key.py --revoke
<label>`, which touches nobody else.

```bash
python scripts/add_key.py --label nour-laptop     # prints the key once
python scripts/add_key.py --list
python scripts/add_key.py --revoke nour-laptop
```

Treat an issued key as the scanning credential it is: it can scan any target in
any committed scope. Rotate by issuing a new key and revoking the old one.

## Scope: verified or attested

The API key is the real control. Scope is a second gate, and it comes in two
strengths. The response never blurs them: `authorization.verification` is
either `verified` or `attested`.

**verified** - a scope file is committed at `data/engagements/<handle>.json` for
that program. The target must match one of its entries. If the caller also
declares an entry, the declaration must agree with the stored scope, or the
request is refused with `declaration_mismatch`. This is the strict path, and it
is what you want for any program whose scope you have on hand.

**attested** - no scope file exists for that program. The caller must name the
entry it is scanning under (`scope_entry`), the target must match that
declaration, and the run record stores the program handle, the declared entry
and the caller's key label. Nothing in this app can check that declaration
against the program's published policy: HackerOne serves program pages as a
JavaScript shell with no scope data a server can read, and there is no keyless
scope API. An attested scan is a record of what the caller claimed, not a check
of it. If you need it to be a check, commit the scope file.

Both paths are per program, so a deployment can be strict where it matters and
attested everywhere else without any code change.

| entry | matches | does not match |
| --- | --- | --- |
| `api.example.com` (exact) | that host only | `x.api.example.com`, `example.com` |
| `*.example.com` (wildcard) | any host with at least one extra label | `example.com` |
| `198.51.100.0/24` (cidr) | addresses in the range | anything else |

`out_of_scope` entries are checked first and win. A committed scope file that
cannot be parsed authorises nothing, so a broken file falls back to the
attested path, which still requires a declaration.

## Tool source is not public

The source of the tools is not served to anonymous visitors.

- `GET /tool/<id>` renders the review only. The script is not read for the
  page and there is no source tab.
- `GET /download/<id>` sits behind the same API key gate as everything else.
  It exists for the owner's own tooling; the UI no longer links to it.
- No listing carries a script path or source: `/api/tools` returns ids, names,
  categories, groups and versions, and the index shows descriptions and tags.
- What a caller does see is a tool's own stdout and stderr, and only with a
  valid key. A Python traceback can quote one line of the failing source, so
  treat the key as the control that keeps that in the right hands.

## The HackerOne header

HackerOne asks researchers to send `HackerOne: <handle>` on every request made
while testing a program, so their traffic is identifiable as legitimate
testing. The app sends it when a handle is configured, either per request
(`hackerone_handle`) or for the whole deployment (`ARSENAL_HACKERONE_HANDLE`).

How it is attached: before a tool starts, the runner writes a `sitecustomize.py`
into the tool's sandbox and puts it on the child's `PYTHONPATH`, so the header
is patched into `http.client` at interpreter start up. That covers `requests`,
`urllib.request` and bare `http.client`. It does not cover a tool that speaks
another protocol (raw sockets, DNS, ICMP); no HTTP header can be added there.

The handle is validated (letters, digits, dash, underscore, dot, up to 64
characters) before it reaches a header, so it cannot inject one.

**With no handle configured, nothing is sent, and a scan run that way does not
carry the header HackerOne asks for. Those runs are outside that program's
stated testing rules.** The app does not invent a handle to fill the gap.

## The run record

Every tool run writes one JSON line with `scan_id`, the caller's `key_label`,
the `program`, the `scope_entry`, `verification` (`verified` or `attested`),
`attested_by`, the tool id and version, the target and the outcome. It goes to
stderr, which Vercel keeps in Runtime Logs, and to an append-only file when
`ARSENAL_RUN_LOG` points at a writable path. Recording never fails a run and
never contains a key, a hash or a secret.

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
- **A committed scope is only as good as its last commit.** If a program
  changes its scope, re-run the sync script and commit again.

## The HackerOne token

The deployment never talks to HackerOne and needs no token. Program scopes are
public information, so each program's scope is a committed file under
`data/engagements/` and the server only reads it.

`scripts/sync_scope.py` writes such a file on your machine:

```bash
export HACKERONE_API_USERNAME=<token identifier>
export HACKERONE_API_TOKEN=<token value>
python scripts/sync_scope.py example-program
git add data/engagements/example-program.json && git commit
```

The token is read from your shell at run time, never written to the repository,
never printed and never logged. The script makes one request per program, capped
at three pages, and skips assets that are not hosts (source code, hardware,
mobile apps, smart contracts) because this app can only scan hosts.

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
