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
- Run the suite on the rebased tree. CI runs it again on every push and pull request
  (`.github/workflows/ci.yml`), and a red build is the contract failing in public.
- A test that cannot run in CI for an environment reason is excluded **by name with
  the reason**, never skipped silently. A skipped test in a contract is a broken
  contract.

## Changing a tool

Read the tool before you change it. A tool that reports a finding it did not observe
is worse than a tool that reports nothing: the second wastes a run, the first wastes
someone's trust. When a control fails, suspect the control first - five times in one
night the test was wrong and the tool was right.
