# The execution worker

The public app does not run containers. It runs on Vercel, where there is no
daemon, and the decision of 25 Dec 2026 was that it never will: execution moves to
a machine that holds the daemon, the app keeps the UI and the control plane, and no
machine that executes has a public surface.

This document says what that worker is, what crosses the channel, and what it does
not do yet.

## The shape

```
caller ──POST /api/run_tool/<tool>──▶ app (Vercel)
                                      │  no daemon: the run is enqueued
                                      │  202 {job_id, poll}
                                      ▼
                              queue (Redis REST, or a directory)
                                      ▲
                                      │  signed claim
                              worker (a host with Docker)
                                      │  runs data/scripts/<tool>.py, which runs
                                      │  the tool's own engine and therefore the
                                      │  container boundary
                                      ▼
                              signed complete: document + image id
caller ──GET /api/jobs/<job_id>──▶ app
```

The worker opens no port. It is not reachable from the internet, because it
answers nothing: it calls the app, the app does not call it.

### Reading a job back

A job belongs to the caller that enqueued it. The job records the caller id and,
for display only, its label; `GET /api/jobs/<id>` compares the id, so two keys
that share a label do not see each other's jobs and a renamed key keeps its own.

A job that is missing and a job that belongs to someone else answer the same
thing: `404`, code `not_found`, message `no such job`, no detail. Anything else
would let a caller learn that an id exists without being allowed to read it, and
the test that holds this compares the two responses to each other rather than
testing each case on its own.

Jobs enqueued before the owner was recorded have no owner, and no caller id
matches an empty owner: those jobs are closed to this API rather than readable by
whoever asks for them.

## How a run's mode is decided

`EXECUTION_MODE` says `worker` or `local`, and it is configuration, not a reading of
the host. An unset value is a configuration defect and the run is refused with
`execution_mode_unavailable`; a value this build does not know is refused the same
way; `auto` is a development mode and is refused where the deployment names itself
anything else.

The probe no longer chooses the mode. It reports readiness, grade by grade: a docker
binary, a daemon that answers, the image at the reference the tool declares, and a
container that can actually be created with the network policy a run needs. A missing
grade resolves to `local_unavailable` - a routing answer, refused before a package is
read - and never to `local`. On the worker side the grades are a secret that is a
secret rather than merely present (32 characters, not a placeholder, not low
entropy), the switch, and a heartbeat fresher than the window.

The decision travels on the run: required and resolved mode, the reason, the probe
snapshot with its timestamps, the instance and build that decided, and what executed
and where. Two records of the same request served by two instances are only
comparable if they carry that.

## The channel

`engine/worker_protocol.py`. Every request is signed with HMAC-SHA256 over

```
METHOD \n PATH \n TIMESTAMP \n NONCE \n SHA256(body)
```

- a signature for `claim` does not verify on `complete`, because the method and
  path are inside it;
- a body altered in flight is refused, because its hash is inside it;
- a request older than `MAX_SKEW_SECONDS` (300) is refused;
- a replayed nonce is refused by the queue's nonce store, so the timestamp window
  is not the only defence;
- a deployment without `ARSENAL_WORKER_SECRET` has no channel: every worker route
  answers `not_configured`.

## The queue

`engine/job_queue.py`, two backends behind one interface:

| backend | when | notes |
| --- | --- | --- |
| `FileQueue` | a single host, CI, tests | one JSON document per job, atomic `os.replace` |
| `RedisQueue` | the serverless deployment | Upstash REST, the same protocol `engine/access.py` uses |

A job carries the tool id, the reader, the argv, the package **hash** and size, the
program and the caller. The package itself is stored beside the job, not inside
it, and the worker fetches it by job id.

States: `queued → claimed → done | failed`. A claim takes a lease; a job whose
worker died becomes claimable again when the lease expires. That is the only
recovery there is.

## What the worker does with a job

1. checks the package it fetched against the hash the job carries, and refuses the
   job if they differ - running the wrong bytes and saying so is worse than
   refusing;
2. runs `data/scripts/<tool>.py` with the argv the app sent, the placeholder
   replaced by its own copy's path, and the `ARSENAL_*` environment;
3. posts the document, the image id, the timings and the tool's exit code back,
   signed;
4. removes the job's directory whatever the ending was.

The container is the ephemeral environment, and it is the tool's own: `--rm`, no
network, a read-only root, a bounded `noexec` tmpfs for output, dropped
capabilities, no new privileges, and the tool's memory and pid caps. The worker
adds nothing to that boundary and takes nothing from it.

## The switch

`engine/availability.py` offers the container tools only when a worker has
answered recently:

- `ARSENAL_EXECUTION_WORKER` must be `on` (or `1`/`true`);
- the queue must hold a heartbeat younger than `HEARTBEAT_TTL_SECONDS` (120).

A worker that dies stops counting within the window and the tools go back to
`unavailable` on their own. Nothing turns them on by hand. The marker reaches the
product three ways: `/api/tools` carries `available` and the reason, the tool page
shows it above the review, and `api_run_tool` refuses with `tool_unavailable`
(409) before a package is read or a gate is asked.

`security_lab` and `security_lab_deep` are the two tools that carry the marker.

## Egress

The container has none: `--network none` is part of the boundary. The worker's own
egress is the app. `ARSENAL_EGRESS_PROXY` routes those requests through a proxy and
`ARSENAL_EGRESS_LOG` writes one line per request, so what the worker talked to is a
file a person can read. Unset, the log records that no proxy was in use.

## Running it

```sh
export ARSENAL_WORKER_SECRET=...            # shared with the app
export ARSENAL_SECURITY_LAB_IMAGE=curated-arsenal/security-lab:1
export ARSENAL_SECURITY_LAB_DEEP_IMAGE=curated-arsenal/security-lab-deep:1
python worker/worker.py --app-url https://... --worker-id worker-1
python worker/worker.py --once              # one claim, then exit
```

The images must already be on the worker's host. A run never pulls one.

## Limits, stated

- **No worker is deployed yet.** The code and the end-to-end proof exist
  (`tests/test_worker_container.py`); until a machine runs it with a secret, the
  published build still answers `tool_unavailable` for both container tools.
- **The Redis backend has only been exercised through its own interface.** The
  file backend is what CI runs; the REST backend is the same protocol as
  `engine/access.py`, but it has not been pointed at a real Upstash from a worker.
- **A channel with no secret is a startup fact, not a request's discovery.** When
  the secret is unset or blank, the app says so at import and in `/api/health`
  (a `worker_channel` block naming whether it is configured, what the worker
  routes will answer, and why), and every `/api/worker/*` route answers `503`
  `not_configured` with `worker_channel_unconfigured`. A caller cannot produce
  that reason code by sending a bad request.
- **One shared secret, not per-worker identity.** Every worker presents the same
  secret; the channel says "a worker", not which one. Revoking one worker means
  rotating the secret for all of them.
- **The lease is the only recovery.** A job that kills its worker repeatedly is
  claimable again every lease; there is no attempt limit and no dead-letter state.
- **One package per job, no streaming.** The package is fetched whole and checked
  whole; the queue holds a hash, not bytes, but the fetch is a single response.
- **The caller polls.** `202` returns a job id and a poll url; nothing pushes, and
  the UI does not poll yet, so a queued run is visible through the API before it
  is visible on the page.
- **The worker's own egress is not isolated**, only logged and optionally proxied.
  The isolation the design promises is the container's, and the container has no
  network at all.
- **The image must carry the tool's default tag.** The runner hands the tool a scrubbed environment (a fixed set of names), so an `ARSENAL_SECURITY_LAB_IMAGE` set in the worker's own environment does not reach the child. Build the image as `curated-arsenal/security-lab:1` and `curated-arsenal/security-lab-deep:1`, which is what the declaration in `config/tool_requirements.json` names.
