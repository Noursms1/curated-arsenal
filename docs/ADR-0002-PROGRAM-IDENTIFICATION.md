# ADR-0002: a run does not proceed without the identity its program policy requires

- Status: Accepted
- Date: 2026-12-27
- Decided by: Nour Omar, 2026-12-27
- Scope: the run path of this repository, and the program profiles it reads
- Related: [ADR-0001](ADR-0001-EXECUTION-ENVIRONMENTS.md), `config/program_profiles.json`, `engine/program_scope.py`

This record decides one thing: what a run does when the program's policy says how the researcher
must be identified in a request header, and the run has no handle to render into that header. It
does not decide the wider question of what a run may send when a policy names no header at all.

## Goal

A run that goes out on a program's systems should be identifiable as the researcher the policy
asks for. Where the run cannot be identified as asked, the run should not go out at all, and the
reason should be visible before the first request rather than after it.

## Context

A program profile carries the identification a policy names. For amazonvrp the policy requires the
researcher handle in the `User-Agent` header, of the form `amazonvrpresearcher_<username>`. On main
before this change the profile carried the identification entry but no required-headers block, so
`required_headers()` answered `policy_named_none` and the run sent no `User-Agent` at all. A run
could therefore reach the program's hosts unidentified, and the gate that should have caught it
passed it instead. The two tests that fail on main are `tests/test_inventory_first_run.py:45` and
`:50`: the first gets `{'headers': {}, 'problems': [], 'state': 'policy_named_none'}` where it
expects a refusal, and the second shows a run with no handle coming back clean.

## Decision

A run whose program policy requires a researcher handle in a header, and which has no handle to
render, does not proceed.

A default User-Agent is not a researcher handle and does not satisfy a policy that requires one.

The refusal names the required header and handle that could not be rendered; it does not invent or
substitute an identity.

## What this record does not decide

What a run may send when the program's policy names no header at all is not settled here. That
question is open, and a default `User-Agent` for such a program is neither approved nor refused by
this record.

## Consequences

- `config/program_profiles.json` carries `required_headers` with the handle the policy names, for
  amazonvrp only. As of 2026-12-27, amazonvrp is the only profile carrying that block.
- A profile that states the identification but cannot render the handle refuses the run instead of
  sending a default.
- A profile regeneration must keep the required-headers block; a test fails if it does not.
- The one committed header value that still named the old handle is corrected in
  `data/engagements/rabbit.json`.
