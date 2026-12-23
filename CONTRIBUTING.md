# Contributing

## The contract comes first

The five lines at the top of the README are the project's contract. They are not a
style guide and they are not aspirational: each one is enforced by a test named after
it in `tests/test_contract_principles.py`.

**A new principle requires a new test.** A principle added without a test weakens the
contract rather than extending it, because it reads as protection while nothing
breaks when it is violated. If the principle cannot be tested yet, it does not go in
the README; it goes in `docs/` as an open question with the reason it cannot be
enforced today.

A test that can never fail is not protection either. When a principle is already
enforced by the code, the test asserts the enforcement and says so in its docstring,
so that removing the enforcement breaks the build.

## Before a push

- Rebase on `origin/main`; never force-push.
- Run `python3 scripts/presubmit.py` before `scripts/preflight.py`: it runs the whole
  suite as one invocation and writes `.presubmit.json`, which is the count and the
  selection the next command compares with the tree. A run over the files you touched
  writes a record too, and the next command refuses it, because a green that covers a
  selection is not a green.
- Run `python3 scripts/preflight.py all --repo Noursms1/curated-arsenal` next. It
  checks the facts the suite cannot see - a workflow `script:` the emulator action
  would split, a push that would join a busy concurrency group, the token's own
  account of its permissions, a package's ABIs against the device's, whether the two
  sources of the HackerOne identity agree, and whether the recorded run covered the
  suite this tree collects. `0` is a pass, `1` a refusal, and `2`
  means something could not be established here, which is not a pass either. The cases
  behind each check are `docs/CI-LESSONS.md`.
- Read the last run's conclusion on `main` as well as the queue. Queue-clear is not
  main-healthy: a push onto a red head earns a red verdict that says nothing about
  your change.
## Before a run that publishes

A run that writes a document a reader will treat as the current measurement needs an
approved plan, and the guard refuses it without one:

- `python3 scripts/run_plan.py plan benchmark` builds the plan from the repository and
  refuses when the fixtures and the matrix disagree.
- `python3 scripts/run_plan.py approve <plan> --by <who> --words <what they said>`
  records a decision someone made. It does not make one.
- The executor recomputes the plan's hash before it does any work, and compares what
  happened with what the plan said before it writes anything. A run that ended in any
  state but `completed` publishes nothing.

The three records, the states and the deviations are `docs/RUN-PLAN.md`.

- Run the suite on the rebased tree. CI runs it again on every push and pull request
  (`.github/workflows/ci.yml`), and a red build is the contract failing in public.
- A test that cannot run in CI for an environment reason is excluded **by name with
  the reason**, never skipped silently. A skipped test in a contract is a broken
  contract.
- **A run split into chunks is not the suite.** On 2026-12-21 the suite was run here
  as four chunks, because a command in that environment is killed at 120 seconds,
  and every chunk was green. CI then failed on one test. The reason is not the time
  limit: it is that a chunk boundary is invisible from inside the chunk. Each chunk
  is its own process with its own state, so a file at the end of the alphabet was
  never executed at all, and the chunk that ran before it reported success without
  it. Ordering effects between files are not exercised either, because files that
  never share a process cannot show one. The limit only decides how the work is
  split; the gap is the split itself. If the suite cannot run in one process, say
  which files did not run rather than reporting the chunks as green, and treat CI's
  single pass as the first real answer.

## Changing a tool

Read the tool before you change it. A tool that reports a finding it did not observe
is worse than a tool that reports nothing: the second wastes a run, the first wastes
someone's trust. When a control fails, suspect the control first - five times in one
night the test was wrong and the tool was right.
