# Access: requests, callers, plans

Who may run a tool, what plan they are on, and how somebody asks to join.

## The shape of it

| piece | lives in | changes how |
| --- | --- | --- |
| the baseline keys | `config/api_keys.json`, committed | a commit (`scripts/add_key.py`) |
| approved callers, their plans, suspensions, access requests | a state document in an external store | the admin view, at runtime |
| the set of plans | `config/plans.json`, committed | a commit (configuration, not a migration) |
| the admin secret | `ARSENAL_ADMIN_SECRET`, deployment environment only | set the variable, redeploy |

Runtime records win over the baseline for plan and status, with one exception:
a caller revoked in the committed file stays revoked. A commit is the owner's
own instruction and no runtime action undoes it; reactivating such a caller is
refused, and the answer is to issue a new key.

Nothing about a request issues a key. `submit_request` appends a pending record
and stops. Only an approval creates a caller, and the plaintext key exists once,
in the response to that approval. The store keeps the sha256 hash and nothing
else.

## A request, end to end

1. A visitor opens `/request-access` and fills in a name, an email and a short
   "what will you use it for".
2. `POST /api/access/request` validates it and appends a `pending` record with
   the time, the text, and a short hash of the caller's address (never the
   address itself). The answer is always `{"received": true}`: whether an
   address already asked is not something the public form confirms.
3. The form route never touches the tool runner. It cannot start a scan, and
   there is a test that fails if it ever does.
4. Limits: five posts per address per ten minutes on this route, plus the
   shared per-minute limit, plus at most five pending requests per address.

## An approval, end to end

1. The owner opens `/admin`, pastes the admin secret. It is kept in the tab's
   `sessionStorage` and sent as `X-Arsenal-Admin` on every panel call. There is
   no cookie, no session and no account.
2. `POST /api/admin/requests/<id>/approve` with `{"label": "...", "plan": "..."}`
   creates the caller and answers with the plaintext key and
   `key_shown_once: true`. `Cache-Control: no-store` is set on that response.
3. The new key authenticates immediately: `GET /api/whoami` with
   `X-Arsenal-Key: <key>` returns its label.
4. Handing the key over is the owner's job. It cannot be shown again; if it is
   lost, approve a new request or issue a key with `scripts/add_key.py`.

## Suspension and plans

A suspension is read on every authenticated request, so it is in force on the
caller's next call rather than at the next deploy. The refusal is `403`
`unauthorized` with reason `caller_suspended`. Reactivating reverses it.

A plan is a string from `config/plans.json`, defaulting to the file's `default`.
Moving a caller is `POST /api/admin/callers/<id>/plan`. Every plan declares three
positive integers: a per-minute rate, a daily quota for costly operations and a
concurrency ceiling. A null is refused when the file is read, and the fallback
for a file that cannot be read declares the free numbers rather than no ceiling.
A program's own limit is applied after these and still wins, so a plan can never
widen what a program allows. Adding a paid tier is an entry in that file;
payment is not part of this build.

The numbers are resolved in one place (`engine.limits`), in this order: an active
exception, the numbers a key declared for itself (the migration writes these),
then the plan's. `engine.quota` keeps the day's counter in the same state store
under a key of its own, and holds the concurrency slots in the process. Every
change to a key's numbers - a plan move, an exception, a migration - is appended
to the event list in the same document, so the change and its record land
together or not at all.

## The store

A serverless function keeps nothing between invocations and its filesystem is
read-only, so runtime state needs somewhere that persists. Two backends, one
interface:

- **Redis over its REST API** (Upstash, from the Vercel Marketplace). Set
  `ARSENAL_STATE_URL` and `ARSENAL_STATE_TOKEN`; the `UPSTASH_REDIS_REST_*` and
  `KV_REST_API_*` names the integration injects are read too. One document holds
  callers and requests; last-used times are separate hash fields so the frequent
  write does not rewrite the document. Uses `requests`, already a dependency: no
  new package.
- **A JSON file**, `data/access/state.json` by default (`ARSENAL_STATE_PATH`).
  This is what runs locally and in the tests. On a deployment the write fails,
  and the admin view says the change was not saved instead of pretending.

If the store cannot be *read*, every caller is refused (`503`,
`access_state_unavailable`). The baseline cannot express a suspension, so
answering from it during an outage would let a suspended caller through.

If the store has never been written, it seeds from `config/api_keys.json` and
nothing is saved until the first admin action. A fresh deploy therefore keeps
working with the keys already committed.

Wiping the store reverts every caller to the committed baseline. That is the one
way a suspension can be lifted without a decision, so keep the database.

## Known limits

- One document, last write wins. Two admin actions in the same second could lose
  one of them; the admin view is used by one person, and every action returns the
  resulting record so a lost change is visible.
- The committed file must keep at least one active key: with none, the tool API
  answers `503` before the access layer is consulted. That is the existing
  fail-closed behaviour, unchanged.
- Last-used is written at most once a minute per process, and only when the store
  is writable. It is a convenience for the admin view, not an audit trail; the
  run records in `engine/audit.py` remain the audit trail.

## What each key did

A key handed to somebody outside leaves a record. Every authenticated tool call
writes one entry in `engine/usage.py`: the caller's label, the tool, the target,
the time, and how the call ended - the run's status and verdict for a run, the
refusal code and HTTP status for a call that was refused. No key, no hash and no
credential is ever written, and a refusal says the call was refused rather than
what would have run.

It is a record, not a monitor: nothing alerts, polls, or reads a caller's result
on the owner's behalf. `GET /api/admin/usage` (admin secret) returns the entries,
counts per label and per outcome, and what the record is using. The entries live
in the same state store as the rest of the access layer, under a fixed entry
ceiling and byte budget, oldest dropped first and counted in `dropped`. A store that cannot be
written never fails the caller's request: losing a line is worse than a wrong
answer, but refusing work over it is worse still.
