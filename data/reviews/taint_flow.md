# Taint Flow

Tracks a value from a source to a sink in Python source, with the path that carried it.

- **Group:** `code_analysis`
- **Verified:** no network - it reads the files it is given; 487 files in 1.1 seconds
- **Checked:** 2026-12-22 against its control (`tests/fixtures/taint_flow/`), this
  repository's own tree, and the 352-file parent source it was carried from
- **Example:** `python taint_flow.py ./src` or `python taint_flow.py app/handlers.py`
- **Merge state:** canonical

## What it was checked against

A control file with four cases in it, and a second file where nothing may fire:

| case | in `flow.py` | what it must do |
| --- | --- | --- |
| a request value concatenated into a statement | `sql_from_request` | fire, with `request.args.get` -> `user_id` -> `query` -> `cursor.execute` |
| the same value bound as a parameter | `sql_parameterised` | stay silent |
| the same value cast to `int` | `sql_from_a_cast` | stay silent |
| a parameter named `file_path` reaching `open` | `reads_a_parameter_named_like_input` | a lead, tentative, not a flow |
| a constant path | `reads_a_constant` | stay silent |

`tests/test_taint_flow.py` asserts the answer, not the exit code: the flow has to
come out at the line that carries it with the names in between. The control runs
through `engine/runner.py` like every other tool, so the tool proved here is the
tool that runs.

Two real trees, read end to end:

- **the parent source it came from** (352 Python files): 18 flows, 92 leads, 3 files
  that would not parse. Two of the flows are in the largest module and both are
  reachable from an HTTP body: a value from `request.get_json()` interpolated into
  the path of an API request, and the same body's `args` becoming the argv of a
  subprocess.
- **this repository** (487 Python files): 8 flows, 188 leads, nothing unparsed. Five
  of the eight are `sys.argv` or an environment variable reaching `open` or
  `requests`, which is the operator's own input: a flow, and not an attacker.

## What it found wrong in itself on a real tree

Both of these were found by pointing it at real code, and both are now tests:

- **A byte-order mark hid the file.** Python's tokenizer drops a UTF-8 BOM when it
  reads a source file, so the file runs. A plain `utf-8` decode left the mark in the
  text, `ast.parse` refused it, and the file was reported as unparsed. On the parent
  source that was eight files, including its largest module: the tool was silent
  about a file it had never read. It decodes `utf-8-sig` now.
- **A list-form subprocess was called shell injection.** `[sys.executable, path] +
  argv` keeps the shell out of the call. That is argument injection, a different
  class with a different fix, and the report says so now instead of naming a shell
  that is not there.

## Declared limits

- **No cross-file and no inter-procedural flow.** A value that crosses a function
  boundary is not followed, so on the parent source - a Flask application - no flow
  from an HTTP request into a statement was found, because those values are handed
  to helpers. That is the tool's blind spot, not the application's cleanliness.
- **One sanitiser.** A cast to `int`, `float` or `bool` ends a flow. Nothing else
  does: not `str()`, not an allow-list, not a validation function the tool cannot
  see inside.
- **A name is not a source.** A parameter called `path`, `url` or `cmd` produces a
  tentative lead and is counted apart from the flows. It is a place to look.
- **Parse is per interpreter.** A file that only a newer Python can parse is
  reported as unparsed on an older one.
- Zero network requests. Nothing is imported from the file, nothing is executed.

## Where it can mislead

The count of flows is not a count of vulnerabilities. On this repository five of
eight flows were the operator's own command line, and the honest reading of that is
"a flow exists", not "a program is exploitable". What decides the second is whether
the value really comes from someone other than the operator, and that is a question
about the caller, which the tool answers only by naming the source it followed.

The reverse reading is the dangerous one: silence is not cleanliness. The report
carries how many files parsed so a reader can see the difference, and a tree it
could not read says so instead of returning nothing.
