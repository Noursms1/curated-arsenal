# CI as a graph, not a badge

A green badge is a colour. It does not say which commit it is about, which jobs were
required, which of them was skipped, or which step failed. On 2026-12-22 a green was
reported for a run that had not finished on the commit it was reported for, and the
report was a sentence in a message rather than a record anyone could read.

This is the record: `engine/ci_graph.py` reads the workflow, `scripts/ci_evidence.py`
reads the run, and the verdict names the job rather than the colour.

## The graph

Each workflow file is parsed into jobs, each with its rendered name, its `needs:` edges
and its steps. PyYAML is not a dependency of this project, so the workflow is read the
same way `engine/preflight.py` already reads it, and only the `jobs:` section is read: a
trigger key (`push:`, `workflow_dispatch:`) is shaped like a job id and sits at the same
depth, and reading the whole file turned every trigger into a job no run contains.

Two things about a graph are refused rather than tolerated: a `needs:` on a job that does
not exist, and a cycle. Both describe a run that cannot be satisfied.

## The required jobs are read, never written

| source | when it is used | what it gives |
| --- | --- | --- |
| the branch protection definition | when it can be read with the token at hand | its required status check contexts, matched to job ids and rendered names |
| the workflow at the merge commit | otherwise, and always as the fallback | every job in the workflow |

A list of required jobs typed into an evidence record is a claim about the repository made
by whoever wrote the record. That is the thing this replaces, so `required_jobs()` takes a
graph and an optional protection payload, and no way to pass a list.

Which source was used is in the record (`required.source`), so a reader can tell a green
that branch protection asked for from a green the workflow asked for itself.

## The verdict

A required job is green only when it concluded `success`. Everything else is not green:
`failure`, `cancelled`, `skipped`, `timed_out`, `neutral`, `action_required`, `stale`, a
job that has not finished, and a job the run does not contain at all. A required job that
did not run is the one case where the absence of a result is read as a pass, and it is
refused here.

A job with a `strategy: matrix` is one required job with several instances, so it is green
only when every instance is. The record keeps the instance count beside the state, and the
first failing step is named with its job:

```
attempt 1     run 51168237546, completed, failure
  test                         failure      instances=2  failing step: Run the suite
  registry                     success      instances=1
```

A run on another commit is not this commit's evidence. The record names the merge commit
it is about and refuses a run whose `head_sha` is not that commit.

## Attempts are kept, not replaced

A re-run of the same commit is a new attempt, and it goes into the record beside the failed
one:

| field | what it holds |
| --- | --- |
| `attempts` | every attempt at this commit, oldest first, each with its run id, attempt number, status and per-job states |
| `verdict` | the newest attempt's state, because that is the state of the commit now |
| `verdict.reason` | why it is not green, naming the job or the step |

A record that kept only the latest attempt could not show that the first one failed, which
is the fact a reader most needs when a green arrives after a red.

## The command

```
python3 scripts/ci_evidence.py graph    --workflow .github/workflows/ci.yml
python3 scripts/ci_evidence.py required --repo Noursms1/curated-arsenal --branch main
python3 scripts/ci_evidence.py evidence --repo Noursms1/curated-arsenal --sha <sha>
python3 scripts/ci_evidence.py gate     --repo Noursms1/curated-arsenal --sha <sha>
```

`gate` is the promotion check and it is the record reduced to an exit code, the same
convention as `scripts/preflight.py`:

| code | meaning |
| --- | --- |
| `0` | every required job concluded success on this commit |
| `1` | at least one required job is not green, and the reason names it |
| `2` | nothing refused, but the question could not be answered here: no run for the commit, or the API could not be read. Not a pass |

A token is read from the environment and never from an argument. The repository is public,
so the runs are readable without one; the branch protection definition needs a token with
the permission to read it, and without one the record says the required jobs came from the
workflow.

## Where it is wired

`docs/DEPLOY.md` is the promotion path, and it now starts with the gate: a deploy whose
commit is not green in this graph is a guess with a URL. The graph is not part of
`scripts/preflight.py`, because a push and a promotion are different moments: preflight
asks whether a push is safe to make, and this asks whether a commit is finished.

## What this is not

- It does not deploy, and it holds no deploy credential.
- It does not decide whether the required jobs are the right ones. It reads the decision
  the repository already made, in branch protection or in the workflow.
- It does not replace the run page. It is the part of the run page a message can carry:
  which commit, which jobs, which of them is not green, and which step failed.
