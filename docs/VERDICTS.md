# Verdicts: what a run was worth

A run produces a finding list. An empty finding list has two meanings that look
identical: the target is clean, or the check never examined anything. This
document is about the second one, and about the word every run now carries so
the two cannot be confused again.

The rule the product rests on: **the price attaches to a verified result, not to
a run.** So every run is recorded with one of three verdicts, and only two of
them can be billed.

| verdict | what it rests on | billable |
| --- | --- | --- |
| `found` | a finding that carries what produced it: the request and response pair, or the evidence a static check recorded | yes |
| `clean-checked` | the run counted what it examined, and found nothing | yes |
| `not-checked` | everything else, with the reason named | no |

`not-checked` is never shown as clean and never billed. It is not an error
state: it is the honest answer for a run that could not prove it looked.

## The one number that decides it

`requests_sent`, the count `data/scripts/_contract.py` keeps. A tool calls
`_contract.count_requests()`, which patches `http.client.HTTPConnection.request`,
so every request, every redirect hop and every retry is counted by the wrapper
rather than typed by the tool. The count travels in the tool's own JSON payload.

A tool whose script never calls the counter cannot be `clean-checked`, because a
number it printed is a claim, not proof. That check reads the tool's syntax tree
(`engine/verdict.py::keeps_the_count`), so a comment mentioning the count is not
a count and a differently spaced call still resolves.

There is no per-tool declaration to keep in step. One field, one producer, the
same rule for every tool. A tool that does not count is `not-checked`, which is
the honest answer until it does.

## Where the gate is

The verdict is written where runs are recorded, not only where they are shown:

- `engine/audit.py::record_run` takes `verdict` as a required argument and
  refuses anything that is not one of the three. A run record without a verdict
  cannot be written at all. This is a defect in the caller, so it raises rather
  than writing a record that says less than it should.
- `app.py::_tool_payload` attaches the verdict to every payload, so a result
  cannot leave without one.
- `app.py::_record` passes the payload's verdict block into the record, and the
  run routes put `verdict` and `billable` on the response envelope as well as
  inside the result.
- The kept run history carries the verdict per tool, so an order can show which
  of its runs were billable without re-reading a payload.

## The control

A verdict layer that cannot be caught being wrong is decoration. The control is
a set of scripts in `tests/fixtures/verdict_control/`, each started by the real
runner and read through the app's own payload builder:

| fixture | what it is | must come out |
| --- | --- | --- |
| `counts_real` | three real requests, counted by the contract's counter, nothing found | `clean-checked` |
| `counts_zero` | the counter installed, zero sent | `not-checked` |
| `checks_nothing` | a clean-looking payload with no count at all | `not-checked` |
| `checked_clean` | a count the tool typed itself | `not-checked` |
| `found_with_pair` | a finding with its request and response | `found` |
| `tentative` | a detection it cannot stand behind | `not-checked` |
| `failed` | a run that did not finish | `not-checked` |

`checks_nothing` is the case the layer exists for: before this, its empty list
was a clean target. `checked_clean` is the harder one: a tool that prints a
number it never kept is refused, because the number has to come from the counter.

## The honest state of the catalogue

88 live ids sit in the registry. 63 of their scripts call the counter and 25 never
do. Of the 63, the ones that read a local file or reach the network over sockets
rather than HTTP count zero or only part of their traffic, so a clean run from
them reads `not-checked` today. That is the correct answer, and it is also a
to-do list: each of those needs to count what it actually does before its
silence can be sold as a clean result.

This layer does not price anything, does not decide whether a finding is a real
vulnerability (see `docs/PROOF.md` and `docs/VERIFICATION.md`), and does not
gate a run from starting. It decides what the run was worth once it has run.
