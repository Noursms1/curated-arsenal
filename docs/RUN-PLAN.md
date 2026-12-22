# Run plan: the three records a run that publishes is held to

A run that writes something a reader will take as the current measurement is not a
script that ran. It is a claim, and a claim needs the document it was made against.

On 2026-12-22 a benchmark table was published over denominators the run did not have:
the dataset declared one set of samples, the run executed another, and nothing bound the
run to a document naming either. The table read as the current measurement until it was
corrected in public. The plan is the document that would have stopped it, and the two
records beside it are what make the plan evidence rather than intent.

## The three records

| record | where it lives | what it carries | can it change |
| --- | --- | --- | --- |
| the plan | `.arsenal/runs/<plan hash>/plan.json` | typed steps, denominators, permitted writes, network mode and scope, the names of the secrets, stop conditions, the code hashes and the fixture set hash | no. `save()` refuses to replace one, and `load()` refuses a document edited after it was hashed |
| the approval | `.arsenal/runs/<plan hash>/approval.json` | the plan's hash, who approved, when, their words, and whether it is good for one run or is a template | no. Written once; a second decision needs its own record |
| the actual | `.arsenal/runs/<plan hash>/actual-<run id>.json` | what ran, what stopped, what was written, the hash of each output, and every deviation from the plan | no. Written once, before anything is published |

The approval never goes inside the plan's hash. An approval stored inside the thing it
approves changes the thing approved every time someone approves it, and the next
verification fails for a reason that has nothing to do with the run.

`ARSENAL_RUN_PLANS` moves the directory; the default is `.arsenal/runs/`, which is not
committed. These are records of runs, not source: the commit a plan names is in git, and
an approval is a fact about a conversation.

## The plan

| field | what it is |
| --- | --- |
| `kind` | the run this plan is for. One kind today, `benchmark` |
| `code_commit` | the commit the code came from |
| `code` | a sha256 per code path the run will execute, including the matrix that decides which samples run |
| `fixture_set_hash` | one hash over every fixture the run will be pointed at, in step order |
| `steps` | the samples, typed |
| `denominators` | positives, negatives and samples, counted from the steps |
| `network` | mode (`disabled`, `local_only`, `scoped`), the scope, the expected number of requests and what a request is counted in |
| `writes` | every path the run may write |
| `secrets` | the names of the secrets the run needs, and never their values |
| `stop_conditions` | what stops the run, and whether stopping refuses the write or refuses the run |

Nothing in a plan is typed by hand. The steps come from `engine/controls.py`, the
schedule from `docs/TOOL-MATRIX.md`, the hashes from the files, and the denominators are
counted from the steps. A fixture that no row schedules cannot reach a plan: the builder
raises and names it, which is the defect that produced the wrong table in the first
place.

### Typed steps, and no free commands

A step is one of `STEP_FIELDS` in `engine/run_plan.py` with the fields that kind takes
and no others. There is no step whose payload is a shell string, so a plan cannot carry
a command by accident, and a plan carrying a field its kind does not take is refused by
name instead of ignored.

A new kind is added by declaring its fields, giving it an executor, and writing the two
faces of its test. It is not added by accepting whatever a caller sends.

## The trap: the plan's commit is not the code's commit

If a plan is committed, the commit that carries it is newer than the commit it names.
That is not a defect to work around; it is the normal case, and a plan that names the
commit it is stored in is invalid the moment it is committed.

So the plan names `code_commit`, which is the commit the code came from, and carries a
hash per code path and one for the fixture set. At execution the guard:

* hashes every code path again and compares it with the plan;
* hashes every fixture that is a file and compares it with the plan;
* asks git whether `code_commit` is an ancestor of HEAD, rather than whether it is HEAD.

A newer commit that only adds the plan is fine. A newer commit that changes a tool is a
different run, and the code hash refuses it. A commit that is not in this history is
refused, because the tree is then not that code plus commits on top of it.

## The guard, twice

`authorise()` runs before any work: it recomputes the plan's hash, finds the approval
that names it, checks the approval was not edited, has not expired and has not been
spent, and refuses on any of those. Before the work, not after: a run that starts and
then discovers it was never approved has already made the requests.

`compare()` runs after the work and before the write, and every deviation decides the
state the run ends in:

| what happened | code | what it does |
| --- | --- | --- |
| a code path no longer hashes to what was approved | `code_changed` | stops the run |
| a fixture no longer hashes to what was approved | `fixture_changed` | stops the run |
| a fixture the plan names is not there | `input_missing` | blocks the run before the first sample, and records the block |
| `code_commit` is not in this history | `code_commit_not_in_history` | stops the run |
| the run attempted a connection in `disabled` mode | `network_attempted` | stops the run, and records the attempt |
| something was written outside the permitted paths | `write_outside_permitted` | stops the run |
| a sample the plan names did not run, or one ran that it does not name | `sample_missing` | refuses the write |
| a sample ended in no state at all | `sample_unstated` | refuses the write |
| a credential-shaped value appears in the output | `secret_value_found` | refuses the write, and does not redact |
| the request count is not the count the plan expected | `request_count_drift` | pauses for a decision |
| a connection was attempted outside the scope the plan named | `scope_drift` | pauses for a decision, and the refused attempts stay in the record |

A report is rendered into the run's own directory, hashed, and moved into place only
from a run that ended `completed`. Any other state leaves `docs/BENCHMARK.md` byte for
byte as it was.

## The three states carry transitions, not just names

| state | why the run is in it | how it leaves |
| --- | --- | --- |
| `blocked_missing_input` | an input the plan names has not arrived | it resumes when the input arrives. If its arrival changes any hash the plan carries, that is a new plan and a new approval, not a resume of this one |
| `paused_needs_decision` | a person has to decide something: a request-count or scope deviation, a fixture nobody scheduled | the decision is recorded against this run, and it never becomes implicit approval of a different plan |
| `failed_guard` | a guard refused: a hash moved, a write escaped, a secret appeared, a sample went missing | terminal for this run. The fix is a new run with a new plan, never a resume that erases the failure |

A run in `blocked_missing_input` or `paused_needs_decision` has not published anything
either. The state says what to do next; it does not say the run was fine.

## Resuming a paused run

A run that ended `blocked_missing_input` or `paused_needs_decision` has published
nothing. It is continued with `--resume`, and the continuation is a second execution
record that names the one it came from, never an edit of it:

```
python3 scripts/benchmark.py --write --plan /tmp/plan.json --resume run-1a2b3c4d5e6f \
    --decision "the extra requests were the fixture server's; count them once"
```

What each state allows:

| the run ended | `--resume` does |
| --- | --- |
| `blocked_missing_input`, input now present and unchanged | continues, and the new record names the blocked one |
| `blocked_missing_input`, input present with another hash | refuses: the approved plan no longer describes what would run, so this is a new plan and a new approval |
| `paused_needs_decision` without `--decision` | refuses: a paused run resumes on a decision that was taken, and the decision is recorded against that run |
| `paused_needs_decision` with `--decision` | continues, and the decision travels in the new record |
| `failed_guard` | refuses: terminal for that run, and the fix is a new run |

The approval is not consulted again on a resume, because it was spent by the run being
continued. That is why the transitions are the guard: a resume is the only way past a
spent approval, and it is only open to a state that says what a person has to do.

## What this is not

* It does not decide whether a run is a good idea. It records what was decided, by whom,
  and whether the run was the one decided on.
* It does not replace `scripts/preflight.py`, which checks facts about the push: a
  workflow input an action would split, a busy concurrency group, a token's permissions.
* It does not approve itself. `approve()` records a decision a person made, with their
  words; an approval nobody gave is not one this code can produce.
* It does not cover every run yet. The first slice is the benchmark re-measurement,
  because that is the run that failed. Proof runs and hunt waves follow the same three
  records once this one has held.

## Running it

```
python3 scripts/run_plan.py plan benchmark --out /tmp/plan.json
python3 scripts/run_plan.py show /tmp/plan.json
python3 scripts/run_plan.py approve /tmp/plan.json --by "Nour" --words "ok, run it"
python3 scripts/run_plan.py verify /tmp/plan.json
python3 scripts/benchmark.py --write --plan /tmp/plan.json
python3 scripts/run_plan.py actuals /tmp/plan.json
```

`--write` without `--plan` is refused, and the refusal prints the commands above. The
reproduce section of `docs/BENCHMARK.md` carries the same sequence for the run that
published it.

## Where it is wired, and why there

`scripts/benchmark.py` is the one surface wired in this slice. It is where the failure
happened: it measures, it writes a document a reader treats as the current measurement,
and it had no record of what it had been asked to measure. `measure()` now also runs
under the plan's network mode, through the scope guard the runner already installs in
the child, so `disabled` refuses every connection instead of ignoring the setting.

The rest of the repository is untouched: `scripts/preflight.py` keeps its exit codes and
its checks, and nothing else that writes is gated yet.
