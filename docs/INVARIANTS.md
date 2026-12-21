# Invariants: behaviours that are locked, and the gate that keeps them

A habit of withdrawing claims is not a system. This is the system: a registry of
behaviours this repository has proven, where losing one quietly would be worse than
never having had it. The registry is `data/invariants.json`; the gate is
`tests/test_invariants.py`, which runs in the same workflow as the rest of the suite,
so a locked entry cannot disappear without the build going red.

## What an entry carries

- **id** - a stable name, never reused.
- **behaviour** - one sentence, in the present tense, saying what is true.
- **proof** - the test path and test name. A mechanism that cannot be tested carries
  the file and line instead; a behaviour with neither is not an entry.
- **locked_at** - the date it was locked.
- **state** - `locked` or `exited`.
- **why_it_matters** - the failure the lock prevents, so a reader can judge whether the
  lock is still the right one.

## What the gate enforces

For every `locked` entry the test must exist, must not be skipped or marked xfail, and
must pass when run on its own. A deleted test, a renamed one, a `skip` marker or a
weakened assertion that no longer passes fails the build. The document and the registry
are also held together: every locked id has to appear in this file, so the prose cannot
drift from the gate.

## The exit is a record, not a deletion

An entry leaves `locked` only by gaining an entry whose state is `exited`, carrying the
reason, who decided, the date and what replaces it. The old entry stays in the file,
marked, with its reason - the same way a withdrawn claim stays in the case record
instead of vanishing. If a proof has to change, that is an exit with a reason, not an
edit.

## Locked now

| id | behaviour | proof |
|---|---|---|
| `no-redirect-followed` | A 3xx is an observation: the status and the Location are recorded and the destination is never contacted. | `tests/test_no_redirect_invariant.py::test_a_302_is_recorded_and_the_destination_is_never_contacted` |
| `counts-come-from-rows` | A count is derived from the rows it describes. A counter kept beside a list is never a source of truth. | `tests/test_grab_inventory_reconciliation.py::test_the_derived_numbers_match_the_rows` |
| `no-header-claim-without-a-request` | A row that never sent an HTTP request makes no claim about the identification header, and the request-side field is named for what was built, not what was sent. | `tests/test_grab_inventory_reconciliation.py::test_pre_http_rows_make_no_header_claim` |

## Not yet entries

Behaviours that arrive with the open branch - the identifying header on the request a
tool actually makes, the render that refuses rather than falls back, the handle
validation, the header that does not travel outside the scope, and a credential-bearing
header recorded as a name and presence rather than a digest - are added when their
proof lands. An entry with no proof is not an entry.
