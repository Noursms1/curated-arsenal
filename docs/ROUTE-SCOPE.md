# Where a tool is started

<!-- BEGIN generated: tool-start sites -->

## Every place a tool is started

| line | function | route | kind | passes a scope list | checks the operation set |
| --- | --- | --- | --- | --- | --- |
| `app.py:1956` | `_run_one` | not a route | the runner itself | yes | in this function |
| `app.py:2879` | `api_run_tool` | `POST /api/run_tool/<tool_id>` | starts the tool | yes | by `_run_one` |
| `app.py:4487` | `_recon_child_report` | not a route | the runner itself | yes | in this function |
| `app.py:4684` | `api_workflow_recon` | `POST /api/workflow/recon` | starts the tool | yes | by `_run_one` |
| `app.py:4933` | `api_smart_scan` | `POST /api/smart_scan` | starts the tool | yes | by `_run_one` |

## The counts, from that table

- 3 place(s) call `_run_one`, the function that checks the caller's operation set and then starts the tool.
- 3 of those pass a scope list for the run to reach, and 0 do not.
- 3 of the 3 are on a route; the rest are reached from one.
- `runner.run_tool` is called from 2 place(s): `_recon_child_report`, `_run_one`. `_run_one` refuses before it starts anything when the caller's operation set does not name the tool; the chain's own call starts tools inside its child, so it filters the list it hands over instead.
- Every site that starts a tool is covered by the operation-set check, either because it goes through `_run_one` or because its own function filters the list the child is given.

A start that passes no scope list is not a defect on its own: an offline tool reads a file and reaches no host. It is a fact this table states so that the next reader does not have to guess which of the two a line is.

<!-- END generated: tool-start sites -->


