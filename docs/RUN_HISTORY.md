# Run history

Every run is kept so a target can be compared with its own past: what a
researcher did, when, with which tools, and what it found.

## What a run holds

A run is `engine.history.make_run`: the program, the target, the route that
produced it, the scope asset it ran under, the tools and their versions, the
findings with their evidence, and the time. `engine/history.py` owns the shape;
the findings themselves are `engine.findings` records.

## Where it lives

The deployment's existing state store, under a key of its own:

- Redis REST (`ARSENAL_STATE_URL` / `ARSENAL_STATE_TOKEN`) at
  `<ARSENAL_STATE_PREFIX>:history:state`, which is what production uses;
- a JSON document at `<ARSENAL_STATE_PATH>.history.json` otherwise, which is
  what a local run and the tests use.

Nothing is written to the deployment filesystem, which is read-only on Vercel.

## The pruning rule

Two limits, both enforced on every write:

- **newest 200 runs** (`MAX_RUNS`);
- **4 MB for the whole stored document** (`MAX_BYTES`), measured as the UTF-8
  size of the serialized history.

Runs are dropped **oldest first** until the document fits both. The newest run
is always kept, even if it alone is larger than the byte budget: a history that
cannot hold the run just made is not a history. Every drop is counted in
`pruned_runs`, which `History.storage()` reports next to `runs_kept`, `bytes`,
`max_runs` and `max_bytes`, and `GET /api/history` returns it as part of the
listing.

## What a run costs

Measured on a synthetic run shaped like the slack.com recon: 3900 hosts, five
findings (one per step plus per-notable-host findings), three tools. Each
evidence excerpt is capped at 1500 characters by `engine.findings`, so a full
3900-host list cannot ride in one run.

| shape | one run | runs inside 4 MB |
| --- | --- | --- |
| one evidence block per finding | 23.0 KB | 177 |
| three evidence blocks per finding | 53.2 KB | 76 |
| eight evidence blocks per finding | 128.8 KB | 31 |

At the realistic shape the byte budget and the 200-run cap agree closely, and
the byte budget is what binds first. If a step starts emitting many evidence
blocks per finding, the byte budget prunes earlier and `pruned_runs` says so.

## Reading it

- `History.runs(program, target)` newest first;
- `History.latest_with_diff(program, target)` the last two runs and the diff;
- `History.diff(previous, current)` new, gone and unchanged findings, keyed by
  fingerprint, so a finding that persists across runs reads as unchanged
  rather than new;
- `History.export_markdown(run)` one run as a report document.

The routes are `GET /api/history`, `/api/history/target`,
`/api/history/run/<id>` and `/api/history/run/<id>/export`.

## Operational note: the default Google account is a revoked grant

Recorded 2026-12-19 so nobody trips on it silently. On this deployment the
default connected Google account is `nsmsos30@gmail.com`, and its grant is
revoked. The working account is `nsmsos123@gmail.com`, connection
`gmailacct-01MA7JDS6ZV6TVWQ7GWVEGDC5A`, and it is not the default.

A mail or calendar call that omits the account aims at the revoked grant. The
failure looks like missing mail rather than a dead grant, which is why this is
written down in the run record and in `engine/sessions.py` rather than left to
whoever notices. Name the connection id explicitly until the default changes.
