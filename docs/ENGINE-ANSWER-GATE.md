# The engine answer gate

A pull request that changes the run path or a data-file consumer does not merge
until a skill record with `answered_by: engine` answers the question it names.
This is that rule as a check, so the pull request stays open by construction
rather than by discipline.

The check is `.github/workflows/engine-answer-gate.yml`, which runs
`scripts/engine_answer_gate.py` on the pull request's own body. Editing the body
re-runs it.

## What counts as the run path

Anything under `engine/`, `config/`, `data/`, `scripts/` or `harness/`, plus
`app.py` and `build_arsenal.py`. A change there can change what a run does or
what a data file means. Docs, tests, static assets and the workflows are out of
scope: a test cannot make a run do something new.

## What the pull request has to say

Name the question, in the body, on its own line:

    Engine question: what breaks on the run path when the automation reading is unknown

Then land a record under `skills/` whose frontmatter carries the same question
and the engine's answer:

    ---
    name: gate-reads-unknown
    question: what breaks on the run path when the automation reading is unknown
    answered_by: engine
    ---

Matching is punctuation-insensitive and whitespace-insensitive, so the same
question written with a comma or a question mark is the same question.

## Where the record lives

The record is committed into **this** repository, under `skills/`, in the same
pull request it answers. The check reads this working tree and nothing else: it
has no access to another repository's files, so a record kept in the engine's own
repository cannot satisfy it, and a rule that pointed there would fail open in
practice - every pull request would need a waiver.

The engine's registry is where the answer's provenance lives. The copy enforced
here is the one in the pull request, and it is the one a reader of this repository
can open.

## Saying it needs no answer

A change that raises no question for the engine says so, and gives the reason:

    Engine answer: not required
    Reason: this adds a CI check and changes no run behaviour

The waiver is recorded, not skipped: the check writes the reason into the job
summary, so a reader sees why the answer was not required. A waiver with no
`Reason:` line is a failure.

## Failing closed

Every one of these fails the check, with a sentence naming what is missing:

- a run-path change whose body names no question;
- a question no record answers with `answered_by: engine`;
- a record that names the question but is answered by something else (the check
  lists it, with the value it carries);
- a waiver with no reason;
- a body that cannot be read at all.

Run it by hand:

    python3 scripts/engine_answer_gate.py --base origin/main --body-file /tmp/body.md

or with explicit inputs:

    python3 scripts/engine_answer_gate.py \
      --changed-file app.py --changed-file engine/program_rules.py --body "Engine question: ..."
