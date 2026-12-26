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
1b. **Caller status.** The caller's record is read on every request, so a
   suspension recorded a minute ago is in force on the next call rather than at
   the next deploy: `403` with reason `caller_suspended`. That read is the
   access state in `engine/access.py`; if it cannot be read the request is
   refused (`503`, `access_state_unavailable`) instead of falling back to the
   committed key file, which cannot express a suspension. A key revoked in the
   committed file stays revoked whatever the runtime state says.
2. **Rate limit.** Per caller, per minute (`ARSENAL_RATE_LIMIT_PER_MINUTE`,
   default 12, or the caller's plan ceiling when the plan sets one), and then
   per program using that program's own limit from the stored engagement
   (default 6). `429` carries `Retry-After`.
3. **Scope.** The caller names a HackerOne program and, optionally, the
   in-scope entry it is scanning under; the target must match that entry.
   Checked before any process starts. The response says which of three ways it
   was checked: `verified_hackerone` (against the scope HackerOne returned for
   this request), `verified` (against a committed scope file) or `attested`
   (the caller's own declaration, only when it asked for that).

Denials say what happened, not what would have been allowed: no key echo, no
allowlist listing, no program enumeration. `GET /api/health` reports counts
only - key counts, engagement counts and access requests by state - and the keys
it may answer with are the closed list in `HEALTH_CONFIG_KEYS`. It did not hold
to that between 15 and 26 December 2026, when it published the active keys'
labels and the engagement program handles; what went out and what was done about
it is in [the disclosure record](DISCLOSURE-2026-12-26-HEALTH.md).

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

### Callers created at runtime, and the admin secret

An approval in the admin view creates a caller whose hash lives in the access
state, not in this file: the deployment filesystem is read-only, so a key issued
at runtime cannot be committed. It works exactly like a committed key, and it
is listed beside them in the admin view with `origin: state`.

What the admin view can do is issue keys, so it is gated on one secret and
nothing else: `ARSENAL_ADMIN_SECRET`, at least 32 characters, compared in
constant time, with attempts limited per address. Unset or too short means the
whole admin surface answers `503` and issues nothing. The secret is never in the
repository, the state document or a response, and the browser keeps it in the
session's `sessionStorage`: no cookie, no session, no account. There is still no
password system, and a key is still the only credential that runs a tool.

The public request form is not a way in. It writes a pending record and nothing
else, it never touches the tool runner, it is limited per address, and its
answer is identical whether or not that address already asked. A request becomes
a caller only through an approval.

Two failure modes to know. If the access state cannot be read, every caller is
refused; if it has never been written, it seeds from this file and the deploy
behaves as it did before. Wiping the state store reverts every caller to the
committed baseline, so it is the one way a suspension can be lifted without a
decision. `docs/ACCESS.md` has the full model.

## Scope: verified_hackerone, verified_intigriti, verified or attested

The API key is the real control. Scope is a second gate, and it comes in four
strengths. The response never blurs them: `authorization.verification` is
`verified_hackerone`, `verified_intigriti`, `verified` or `attested`, and the
platform that answered is named in `verified_against` and `source`.

The platform is the one the caller named in `program_source`. A request that
names Intigriti is answered by Intigriti or refused: it is never satisfied by a
stored HackerOne engagement and never falls back to a HackerOne lookup, because
the same handle on two platforms is two different programs with two different
scopes. A request that carries an Intigriti token and names no source is refused
(`program_source_required`), since the server would otherwise have to guess.

**verified_hackerone** - the request carried HackerOne API credentials, so the
server pulled the program's structured scope from `api.hackerone.com` during
that request and matched the target against it. This is the strongest path: the
scope is the program's own, not a copy that can drift. `verified_against` reads
`api.hackerone.com` and `source` reads `hackerone_api`. The lookup is checked
before the target check and before any process starts.

**verified_intigriti** - the request named Intigriti and carried a personal
access token, so the server pulled the program's domains and rules of engagement
from `api.intigriti.com` during that request and matched the target against them.
`verified_against` reads `api.intigriti.com` and `source` reads `intigriti_api`.
The rules of engagement are fields, so the gate reads the program's own rate and
required header rather than a reading of its prose; a zero rate is a prohibition
and refuses the run.

**verified** - a scope file is committed at `data/engagements/<handle>.json` for
that program. The target must match one of its entries. If the caller also
declares an entry, the declaration must agree with the stored scope, or the
request is refused with `declaration_mismatch`. This is the strict path when you
want the scope in the repository and no live call.

**A selected program is strict.** When a request says `scope_mode: "program"`,
the target must match the scope HackerOne returns for that program in that
request, exclusions included. If the scope cannot be fetched the scan is
refused; there is no fallback to a committed file or to an attestation, because
a fallback is the one way a selection could end up scanning something the
program does not allow. The refusal names the target, the program and the rule
it hit, and the result carries the program handle and the matched asset with its
eligibility.

**The program's own rules are a second gate.** Scope answers which targets may
be tested; a program's policy answers whether this kind of tool may be used at
all. A program that says "DO NOT use automated tools or scanners. Reports as such
will be closed as N/A." has forbidden the method, not a target, and a scan that
ignores it produces a report the program will close.

Before a tool starts, the program's policy text and every per-asset instruction
are matched against `config/program_rules.json`, the one file to edit when a
phrase needs adding or removing. A match refuses the run with the program's own
sentence quoted and the phrase that matched, so the refusal can be audited
against the policy. A program with no rule text at all is refused too: the check
could not be performed, which is not the same as a program with no restrictions.

**The pre-scan brief reads that same policy.** Before anything runs, the panel
shows a short card built from the policy text the gate already fetched: what the
policy states about automated scanning, its request rate, its testing window,
required identification such as a User-Agent or researcher alias, the classes of
report it closes, and anything else it states as a hard requirement. Every line
is a quote with the matched phrase behind it, from `config/program_brief.json`,
and a point the policy does not address reads "not stated". The card cannot
allow anything: it reports what the program wrote, and it reports this app's own
run-gate verdict as the app's verdict, separately. If the policy could not be
fetched the card says so and carries no lines, so a failed lookup never looks
like a clean policy.

Two things the card is not. It is not a reading of per-asset instructions beyond
the one the gate quotes when it refuses, and it is not complete: where a policy
is long, the card shows the strongest quotes and says there is more. The full
policy is always one tap away under it.

**attested** - only when the caller asks for it. The caller must name the entry
it is scanning under (`scope_entry`), the target must match that declaration,
and the run record stores the program handle, the declared entry and the
caller's key label. Nothing in this app can check that declaration against the
program's published policy. An attested scan is a record of what the caller
claimed, not a check of it. If you need it to be a check, send HackerOne API
credentials or commit the scope file.

The attested path is opt-in per request (`"allow_attested": true`). A request
that sends no credentials and finds no committed file is refused with
`hackerone_credentials_required` (403), so a deployment never falls back to a
declaration by itself.

The order is fixed: HackerOne credentials if they were sent, else a committed
scope file, else a refusal unless the caller opted in to attestation. Credentials
are not silently ignored when a file exists; the live scope is the one used and
the response says so.

| path | what was checked against | label |
| --- | --- | --- |
| HackerOne API | the program's scope from `api.hackerone.com` this request | `verified_hackerone` |
| Intigriti API | the program's domains and rules from `api.intigriti.com` this request | `verified_intigriti` |
| committed file | `data/engagements/<handle>.json` at this commit | `verified` |
| declaration | what the caller said, and nothing else | `attested` |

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
the `program`, the `scope_entry`, `verification` (`verified_hackerone`,
`verified` or `attested`), `attested_by`, the tool id and version, the target
and the outcome. It goes to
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
  `PYTHONIOENCODING`, and `PYTHONPATH`. The server's environment, including the
  API key and the HackerOne token, never reaches a child
- `PYTHONPATH` carries this interpreter's own search path, and nothing else
  from the environment. Without it a child could not import a package the app
  itself imports, because a host that installs dependencies outside the
  interpreter's site-packages only puts that directory on `sys.path`. That was
  a real deploy failure: every tool that needed `requests` reported it missing
  while the app ran fine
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
- **Rate limit state is per process, the daily quota is not.** The per-minute
  window and the concurrency slots are held in memory, so on serverless instances
  each instance counts separately; the daily quota counter lives in the state
  store, and says `durable: false` when a write fell back to memory. Either way a
  ceiling is a guard rail, not a fleet-wide quota.
- **A committed scope is only as good as its last commit.** If a program
  changes its scope, re-run the sync script and commit again.

## HackerOne API credentials

The deployment stores no HackerOne token. A request may carry the researcher's
own API credentials, and the server uses them for that request's scope lookup
and for nothing else:

- sent as the `X-HackerOne-Username` and `X-HackerOne-Token` headers, or typed
  into the settings panel on the site, which keeps them in `sessionStorage` so
  they die with the tab and never touch the repository
- held only for the length of the request, and never written to `data/`, the
  run record, a log line, a response body or an error message. The run record
  keeps the program, the verification label and the target, not the credentials
- cached in process memory for `ARSENAL_HACKERONE_CACHE_SECONDS` (default 300),
  keyed by account and program, so a burst of scans against one program makes
  one lookup instead of one per request. The cache is empty on a cold start and
  is not shared between instances
- one request per page of structured scopes, capped at three pages

Sending one header without the other is refused with
`hackerone_credentials_incomplete` (400). Credentials HackerOne rejects come
back as `upstream_unavailable` (502) with reason `hackerone_credentials_rejected`;
an unreachable API, or a program the account cannot see, comes back the same way
with reason `hackerone_unavailable`.

**The API only returns the scope of programs the account is a member of.** A
non-member gets the same `404` as a program that does not exist, so this is not
a way to read the scope of a program you have not joined, and the app does not
pretend otherwise: that answer is reported as `hackerone_unavailable`. The
browser UI is a convenience over the same API, so it carries the same limit.

`scripts/sync_scope.py` writes the committed-file alternative on your machine:

```bash
export HACKERONE_API_USERNAME=<HackerOne username, or organization token identifier>
export HACKERONE_API_TOKEN=<token value>
python scripts/sync_scope.py example-program
git add data/engagements/example-program.json && git commit
```

The token is read from your shell at run time, never written to the repository,
never printed and never logged. The script makes one request per program, capped
at three pages, and skips assets that are not hosts (source code, hardware,
mobile apps, smart contracts) because this app can only scan hosts. It needs the
same program membership the API path needs.

## Intigriti personal access token

The deployment stores no Intigriti token either. A request may carry the
researcher's own personal access token, and the server uses it for that
request's program and rules lookup and for nothing else:

- sent as the `X-Intigriti-Token` header, or read from `ARSENAL_INTIGRITI_PAT`
  on the deployment. The researcher's own Intigriti username travels the same
  way (`X-Intigriti-Username`, `ARSENAL_INTIGRITI_USERNAME`) and is not a secret
- held only for the length of the request, and never written to `data/`, the run
  record, a log line, a response body or an error message
- cached in process memory for `ARSENAL_INTIGRITI_CACHE_SECONDS` (default 300),
  keyed by a hash of the token and the program id, never by the token itself, so
  a burst of scans against one program makes one lookup
- the authentication scheme the API accepts is remembered per token hash, so the
  two documented schemes are tried once rather than on every request

A token Intigriti rejects comes back as `upstream_unavailable` (502) with reason
`intigriti_credentials_rejected`; a token that is understood but not allowed,
including one whose program terms have changed since they were last accepted,
comes back the same way with reason `intigriti_forbidden`. Neither echoes the
token.

The API only returns programs the account has access to, so it is not a way to
read the scope of a program you have not joined.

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

## Before the admin page reaches production

The rebuilt `/admin` (`templates/admin.html`, `static/js/admin.js`) is on a branch, not on
`main`. Two things have to be true before it is merged. The first is a decision this
branch does not make; the second is code and is done on the branch, with the dashboard
half still outstanding.

1. **A Content-Security-Policy for `/admin`.** The page sends none. It loads one stylesheet
   from `/static`, one script from `/static`, and nothing else: no inline handler, no
   remote font, no third-party script. A policy that says so (`default-src 'none';
   script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:;
   base-uri 'none'; form-action 'none'; frame-ancestors 'none'`) would be the strictest
   thing this deployment sends. It is its own change because a policy that is wrong breaks
   the page silently in the browser, and because the page it protects is the one that
   issues keys. Its place is before production, not after it: a page that issues and
   revokes credentials is not a page to harden once it is live.

2. **A preview that is not production, in two layers.** The page reads and writes the
   state document in the external store, and a Vercel preview inherits the same
   environment variables as production, so an unseparated preview lists real callers and
   changes production on every click.

   *The store separation is code, and it is done* (`engine/environment.py`,
   `engine/access.py`, `engine/keys.py`, `engine/preview_data.py`). A deployment whose
   environment is not `production` gets a document name derived from the configured one
   and never equal to it - `arsenal:access:v1:preview` for the Redis prefix,
   `state.preview.json` for a file - and every store in this codebase derives from
   `state_store_from_env`, so the one place the separation has to hold is the one place it
   is made. The preview also reads `config/api_keys.preview.json`, which holds no keys, so
   no production key authenticates on it, and its store is filled once with the fabricated
   records in `data/preview/fixtures.json`. The environment is `VERCEL_ENV`, or
   `ARSENAL_ENV` when that is set, which wins. `tests/test_preview_isolation.py` holds all
   of it: a preview cannot read or write the production document, a production key does
   not resolve there, the fixtures are what the page shows, and the band is on a preview
   and not on production.

   *The second layer is not code and is not done.* Deployment Protection for preview
   deployments is a Vercel dashboard setting that neither the repository nor an agent can
   read or set, and `vercel.json` carries only the functions block. The owner turns it on;
   until he does, the branch stays unpushed.

   The page says which it is: a preview carries a **PREVIEW** band in its face, above
   everything else, naming the environment, and says that every record on it is made up
   and that nothing done there reaches production.
