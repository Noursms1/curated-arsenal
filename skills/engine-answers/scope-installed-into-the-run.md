> **Superseded on 2026-12-26. Read `docs/ROUTE-SCOPE.md` instead.**
>
> The counts below - 79 start sites, 19 passing the scope, 60 without - were measured
> by `blackbox routes` at Arsenal `9e833da` on 23 December, which is 191 commits behind
> this tree, and they are kept here as the record of that measurement rather than as a
> current figure. They are not to be quoted as current anywhere.
>
> The current inventory is generated from this tree's own syntax tree by
> `scripts/route_scope.py` and written to `docs/ROUTE-SCOPE.md` with the sha it was
> measured at. At `c789873` it reports five sites that start a tool: three `central`
> (scope enforced in the one dispatch point), two `passed`, none `none`, none
> `unknown`. The states, and the guard that fails on `unknown`, are in that document;
> `python scripts/route_scope.py --check` fails when this tree and it disagree.

---
name: scope-installed-into-the-run
question: for every route that starts a tool is the scope it authorised actually installed into the process that will make the requests and would anything fail if it were not
answered_by: engine
---

# Whether the authorised scope reaches the process that sends

## The question

A route authorises a set of hosts. A tool runs in a child process and makes the
requests. Is the scope the route authorised the scope the child enforces, and
would anything fail if it were not?

## The answer

On the three routes that start a tool, yes. There are 79 call sites that start a
tool: 19 pass the scope, 60 start without it, and 0 are unknown. Three routes
reach a start - `app.api_run_tool`, `app.api_workflow_recon`, `app.api_smart_scan`
- and all three reach the child through `app._run_one` at `app.py:1929`, which
passes `scope_hosts` to `engine.runner.run_tool`. `run_tool` installs the guard
only when `scope_hosts` is not `None`, so on those three routes the scope the run
authorised is the scope the child enforces.

The 60 sites that start a tool without a scope are scripts and helpers no route
reaches; their route list is empty, which is the section's way of saying the call
layer found no chain to an entry point. They are reported as start sites without
a scope, not as covered and not as a defect in a route.

## How this was measured

    blackbox routes . --install engine.net_guard.install

on this tree: 79 start sites, 19 passing the scope, 60 without, 0 unknown,
3 routes.
