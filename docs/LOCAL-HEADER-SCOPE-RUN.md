# The local header-and-scope run

One run of the three paths against servers on this machine, with its breakers, and
what it does and does not settle. The harness is
`scripts/local_header_scope_run.py`; run it with
`ARSENAL_NUCLEI_BINARY=<path> python scripts/local_header_scope_run.py --json <file>`.

Every assertion in the harness is on the receiving server, not on the client
raising: a client that refuses after the bytes went out would pass a test written
the other way round.

## What ran, and what it saw

Run on 2026-12-21 against two local servers, the inside one redirecting to the
outside one on `/redirect`.

| face | result | evidence |
|---|---|---|
| python | PASS | in scope: 1 request, `X-Bug-Bounty: HackerOne-local-test` on it. Out of scope: exit 1, 0 requests, refusal names the host. Breaker (no handle): exit 0, 1 request, no header on it. |
| nuclei | PASS | the request whose User-Agent is not this tool's own probe carried `X-Bug-Bounty: HackerOne-local-test`, and the run's own `headers_sent` block records it. Breaker (template redirecting out): 0 requests reached the destination. |
| inventory | PASS | a 301 is recorded with its Location, classification `redirect`, 0 requests reached the destination, and the row carries no header claim. |

## What this settles

- The three paths are wired: a Python tool, the nuclei wrapper and the functions
  the inventory script uses each behave as the gate requires on a local target.
- The header is rendered from the handle and reaches the wire in Python and in
  nuclei, and the nuclei face is proven on the request nuclei itself made rather
  than on the probe this tool sends.
- A run with no program context sends no header, and a request out of scope does
  not leave.
- A redirect is recorded and not followed, in the inventory path and in nuclei.

## What it does not settle

- **The inventory script sends no program header at all.** Its row has no header
  field because there is nothing to record: the script builds its own requests
  with `passive_enum.root_request`, which takes no headers argument. The gate
  condition "the header arrives in the inventory script" is therefore **not met**
  by this run, and the run must not be read as if it were.
- **`header-stays-in-scope` stays `pending`.** This run proves the paths are
  wired; the invariant waits on its library matrix (urllib, requests,
  `http.client`, `socket.create_connection`), which does not exist yet.
- **The ineligible-class filter does not exist.** Nothing in this run prevents a
  request to a host the program lists as an excluded class. The guard limits
  *where* a request may go, not *what* may be reported about it, and the filter
  is the second thing. A green run here is not a green light for a redo.
- **The nuclei breaker is bounded by the argument list, not by a guard.** The
  destination recorded zero because nuclei does not follow redirects without
  being told to, and the wrapper does not tell it to. That is a property of the
  command this wrapper builds, not an interception, and a template that reaches a
  second host by naming it would be refused by nothing - it would simply be a
  request the scope list never saw.

## Gate conditions, as they stand after this run

| condition | state |
|---|---|
| CI green | see the run number reported with this document |
| the Grab profile | not started |
| the ineligible-class filter | not started |
| the guard | partial: child and app-process paths differ, see below |
| the local run proving the header in Python, nuclei and the inventory | Python and nuclei proven; the inventory not met |

The guard's own gap, unchanged by this run: `net_guard.install()` is called only
from the tool bootstrap, so the app's own in-process scanners are outside it.
Six modules are reachable that way and are recorded in
`config/net_sites_decisions.json`.

## What the record has to name, and does not yet

A scope decision lives outside the profile, so a record of a run has to say where
it came from. Three fields, and their state today:

| field | state |
|---|---|
| profile hash | absent: no Grab profile exists yet, so there is nothing to hash. It will be the sha256 of the profile file as committed. |
| snapshot date | 2026-12-21T16:48:00+02:00, the read time recorded in `data/policies/grab.md` - the policy text this work quotes, not a scope. |
| scope source and version | absent: `scripts/sync_scope.py` has not been run, so there is no scope file and no version. The scope in force for any run today is the program's public policy text, and it is not `verified_hackerone`. |

Absent is recorded as absent. A run that named a scope it did not have would be
worse than one that says it had none.
