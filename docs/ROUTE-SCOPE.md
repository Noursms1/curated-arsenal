# Where a tool is started

<!-- BEGIN generated: tool-start sites -->

Measured at `297d1da`, by `scripts/route_scope.py`.

## Every place a tool is started

| line | function | route | kind | passes a scope list | state |
| --- | --- | --- | --- | --- | --- |
| `app.py:2007` | `_run_one` | not a route | the runner itself | yes | `central` |
| `app.py:2930` | `api_run_tool` | `POST /api/run_tool/<tool_id>` | starts the tool | yes | `central` |
| `app.py:4538` | `_recon_child_report` | not a route | the runner itself | **no** | `none` |
| `app.py:4735` | `api_workflow_recon` | `POST /api/workflow/recon` | starts the tool | yes | `central` |
| `app.py:4984` | `api_smart_scan` | `POST /api/smart_scan` | starts the tool | yes | `central` |

## The counts, from that table

- 3 place(s) call `_run_one`, the function that checks the caller's operation set and then starts the tool.
- 3 of those pass a scope list for the run to reach, and 0 do not.
- 3 of the 3 are on a route; the rest are reached from one.
- `runner.run_tool` is called from 2 place(s): `_recon_child_report`, `_run_one`. `_run_one` refuses before it starts anything when the caller's operation set does not name the tool; the chain's own call starts tools inside its child, so it filters the list it hands over instead.

| state | sites | what it claims |
| --- | --- | --- |
| `central` | 4 | scope enforced centrally, in the one dispatch point |
| `passed` | 0 | scope passed at the site, and the operation set checked there |
| `none` | 1 | no scope list, declared below and reviewed |
| `unknown` | 0 | not classified - the guard fails on this |

- No site is unclassified. A new tool-start site that nobody places lands in `unknown` and fails the guard.
- `_recon_child_report` passes no scope list, declared: the chain runs in a child and its scope starts empty on purpose: every host it fetches is declared first and the program's scope answers, so the list it is handed is empty by design and the declarations are the control.

A start that passes no scope list is not a defect on its own: an offline tool reads a file and reaches no host. It is a fact this table states so that the next reader does not have to guess which of the two a line is.

<!-- END generated: tool-start sites -->




