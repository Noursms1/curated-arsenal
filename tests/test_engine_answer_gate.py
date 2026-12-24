# -*- coding: utf-8 -*-
"""The engine-answer gate: it fails closed, and it fails for the right reason.

The rule these tests hold: a pull request that changes the run path or a
data-file consumer does not merge until a skill record with `answered_by:
engine` answers the question the pull request names, or the pull request says in
writing that it needs no answer and why. A silent skip is a failure.
"""
from __future__ import annotations

import importlib.util
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "scripts", "engine_answer_gate.py")


def _load():
    spec = importlib.util.spec_from_file_location("engine_answer_gate", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


gate = _load()

QUESTION = "what breaks on the run path when the automation reading is unknown"


def _record(directory, name, question, answered_by):
    folder = os.path.join(directory, name)
    os.makedirs(folder, exist_ok=True)
    body = "---\nname: %s\nquestion: %s\nanswered_by: %s\n---\n\n# %s\n" % (
        name, question, answered_by, name)
    with open(os.path.join(folder, "SKILL.md"), "w", encoding="utf-8") as handle:
        handle.write(body)
    return folder


# ------------------------------------------------------------ the gate surface
@pytest.mark.parametrize("path,expected", (
    ("app.py", True),
    ("engine/program_rules.py", True),
    ("config/program_profiles.json", True),
    ("data/tools.json", True),
    ("scripts/map_ineligible_classes.py", True),
    ("docs/RUN-PLAN.md", False),
    ("tests/test_program_rules.py", False),
    ("static/js/arsenal-client.js", False),
))
def test_what_counts_as_the_run_path(path, expected):
    assert gate.is_gate_surface(path) is expected


def test_a_pull_request_that_touches_no_run_path_file_needs_no_answer(capsys):
    code = gate.main(["--changed-file", "docs/RUN-PLAN.md", "--body", "anything"])
    assert code == 0
    assert "needs no engine answer" in capsys.readouterr().out


# --------------------------------------------------------- failing closed, twice
def test_a_run_path_change_with_no_question_fails_and_says_what_is_missing(capsys):
    code = gate.main(["--changed-file", "app.py", "--body", "No description provided."])
    assert code == 1
    out = capsys.readouterr().out
    assert "names no engine question" in out
    assert "answered_by: engine" in out
    assert "Engine answer: not required" in out


def test_a_body_that_cannot_be_read_fails_closed(capsys):
    code = gate.main(["--changed-file", "app.py", "--body-file", "/nonexistent/body.md"])
    assert code == 2
    assert "could not be read" in capsys.readouterr().out


def test_a_waiver_without_a_reason_is_not_a_waiver(capsys):
    body = "Engine answer: not required\n"
    code = gate.main(["--changed-file", "app.py", "--body", body])
    assert code == 1
    assert "records no reason" in capsys.readouterr().out


# ----------------------------------------------------------- passing, two ways
def test_a_question_answered_by_the_engine_passes(tmp_path, capsys):
    skills = str(tmp_path / "skills")
    _record(skills, "gate-reads", QUESTION, "engine")
    body = "Engine question: %s\n" % QUESTION
    code = gate.main(["--changed-file", "engine/program_rules.py", "--body", body,
                      "--skills-dir", skills])
    assert code == 0
    assert "answered_by: engine" in capsys.readouterr().out


def test_a_waiver_with_a_reason_passes_and_the_reason_is_recorded(tmp_path, capsys):
    summary = str(tmp_path / "summary.md")
    body = ("Engine answer: not required\n"
            "Reason: this adds a CI check and changes no run behaviour\n")
    code = gate.main(["--changed-file", "scripts/engine_answer_gate.py", "--body", body,
                      "--summary-file", summary])
    assert code == 0
    assert "PASS by waiver" in capsys.readouterr().out
    recorded = open(summary, encoding="utf-8").read()
    assert "this adds a CI check and changes no run behaviour" in recorded


# ------------------------------------------- a record that does not answer it
def test_a_record_answered_by_something_else_is_not_an_answer(tmp_path, capsys):
    skills = str(tmp_path / "skills")
    _record(skills, "gate-reads", QUESTION, "model")
    body = "Engine question: %s\n" % QUESTION
    code = gate.main(["--changed-file", "app.py", "--body", body, "--skills-dir", skills])
    assert code == 1
    out = capsys.readouterr().out
    assert "no skills/ record in this repository with `answered_by: engine` answers it" in out
    assert "answered_by: model" in out


def test_a_question_written_differently_still_matches(tmp_path):
    skills = str(tmp_path / "skills")
    _record(skills, "gate-reads", "What breaks on the run path, when the reading is unknown?",
            "engine")
    body = "Engine question:  what breaks on the run path when the reading is unknown\n"
    assert gate.main(["--changed-file", "app.py", "--body", body,
                      "--skills-dir", skills]) == 0


def test_the_first_engine_answered_record_is_in_this_repository():
    """The gap this file used to record is closed, so the snapshot is inverted.

    The first record answered by the engine is `skills/observation/evidence-key`,
    landed with the evidence store. This asserts the gate finds it in this tree
    and that it names a question: the snapshot of the gap became a snapshot of
    the first answer.
    """
    found = gate.records(os.path.join(ROOT, "skills"))
    answered = [(path, question) for path, question, answered_by in found
                if answered_by == "engine"]
    assert answered, "no record in skills/ is answered by the engine"
    for path, question in answered:
        assert question.strip(), path


# ------------------------------------------- the third form: a decision reference
def test_a_recorded_decision_reference_passes_the_gate(capsys):
    body = ("Decision reference: the owner's 24 Dec 2026 decision that a step's own "
            "reading gates the run, recorded in the merge record of PR #22 and in the "
            "engine-gate todo.\n")
    code = gate.main(["--changed-file", "scripts/engine_answer_gate.py", "--body", body])
    assert code == 0
    out = capsys.readouterr().out
    assert "PASS by decision reference" in out
    assert "24 Dec 2026" in out


def test_a_decision_line_with_no_reference_is_refused(capsys):
    body = "Decision reference: the owner approved this.\n"
    code = gate.main(["--changed-file", "scripts/engine_answer_gate.py", "--body", body])
    assert code == 1
    out = capsys.readouterr().out
    assert "it is not a reference" in out
    assert "where that decision is recorded" in out


def test_a_decision_line_with_no_value_is_refused(capsys):
    body = "Decision reference:\n"
    code = gate.main(["--changed-file", "scripts/engine_answer_gate.py", "--body", body])
    assert code == 1
    assert "it is not a reference" in capsys.readouterr().out


def test_a_body_with_no_form_at_all_still_fails_and_lists_all_three(capsys):
    code = gate.main(["--changed-file", "app.py", "--body", "No description provided."])
    assert code == 1
    out = capsys.readouterr().out
    assert "names no engine question" in out
    assert "Engine question:" in out
    assert "Decision reference:" in out
    assert "Engine answer: not required" in out


def test_the_waiver_form_still_passes_unchanged(capsys):
    body = "Engine answer: not required\nReason: the change raises no engine question.\n"
    code = gate.main(["--changed-file", "app.py", "--body", body])
    assert code == 0
    assert "PASS by waiver" in capsys.readouterr().out
