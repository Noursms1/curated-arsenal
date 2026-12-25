# -*- coding: utf-8 -*-
"""The interface-claims register: a number on the page carries a type and a source.

The lesson: the tool pages draw an Accuracy / Coverage / Ease of Use / Speed /
Stealth radar and order the listing by a confidence score, and neither number is
measured. The register names every number, gives it a provenance, and fails the
build when a number arrives without one. `unproven` is a label for the debt that is
already here, not a way in.

Every case has two faces: the input the check refuses, and the input it passes.
"""
from __future__ import annotations

import copy
import importlib.util
import json
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

_SPEC = importlib.util.spec_from_file_location(
    "interface_claims_register",
    os.path.join(ROOT, "hunt-scripts", "interface_claims_register.py"))
register_module = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(register_module)

TOOLS = json.load(open(os.path.join(ROOT, "data", "tools.json"), encoding="utf-8"))["tools"]
REGISTER = json.load(open(os.path.join(ROOT, "data", "interface_claims.json"), encoding="utf-8"))
MANIFEST = json.load(open(os.path.join(ROOT, "hunt-scripts", "manifest.json"), encoding="utf-8"))

VECTOR = {"Accuracy": 7, "Coverage": 7, "Ease of Use": 8, "Speed": 8, "Stealth": 8}


def _kinds(violations):
    return sorted(violation["kind"] for violation in violations)


def _register(**overrides):
    payload = copy.deepcopy(REGISTER)
    payload.update(overrides)
    return payload


def _with_new_record(**fields):
    tools = copy.deepcopy(TOOLS)
    record = {"id": "a_new_tool", "review_path": "", "confidence_score": 50}
    record.update(fields)
    tools.append(record)
    return tools


# --------------------------------------------------------------------------
# The tree as it stands: the gate CI runs
# --------------------------------------------------------------------------
def test_the_committed_tree_passes_the_register():
    violations, totals = register_module.check_register(REGISTER, TOOLS)
    assert violations == [], violations
    assert totals["records"] == 176


def test_every_script_in_the_directory_is_recorded_and_carries_its_header():
    violations = register_module.check_records(os.path.join(ROOT, "hunt-scripts"), MANIFEST)
    assert violations == [], violations


def test_the_document_is_the_one_the_register_generates():
    """The document is generated, so it cannot drift from the data it describes."""
    violations, totals = register_module.check_register(REGISTER, TOOLS)
    generated = register_module.render_doc(REGISTER, totals)
    committed = open(os.path.join(ROOT, "docs", "INTERFACE-CLAIMS.md"), encoding="utf-8").read()
    assert generated.strip() == committed.strip()


def test_the_counts_are_the_ones_the_registry_gives():
    """The numbers the document states are recomputed here, including the 143."""
    _violations, totals = register_module.check_register(REGISTER, TOOLS)
    assert totals["with_metrics"] == 171
    assert totals["vectors"] == 21
    assert totals["largest_vector"] == 143
    assert totals["declared_scores"] == 8
    assert totals["default_scores"] == 69
    assert totals["by_state"]["computed"] == 69
    assert totals["by_state"]["none"] == 171 + 107
    assert totals["by_state"]["decision"] == 0
    assert totals["by_state"]["quote"] == 0


# --------------------------------------------------------------------------
# A number with no provenance
# --------------------------------------------------------------------------
def test_a_record_with_an_unregistered_vector_is_refused():
    tools = _with_new_record(metrics={"Accuracy": 9, "Coverage": 1, "Ease of Use": 2,
                                      "Speed": 3, "Stealth": 4})
    violations, _totals = register_module.check_register(REGISTER, tools)
    assert "unregistered_number" in _kinds(violations)
    assert "a_new_tool" in " ".join(violation["detail"] for violation in violations)


def test_a_record_with_an_unregistered_score_is_refused():
    tools = _with_new_record(confidence_score=77)
    violations, _totals = register_module.check_register(REGISTER, tools)
    assert _kinds(violations) == ["unregistered_number"]


def test_a_new_record_at_the_review_file_default_needs_no_group():
    """The formula is the provenance, so a new record it produces is already covered."""
    tools = _with_new_record(confidence_score=50)  # no data/reviews/a_new_tool.md
    violations, _totals = register_module.check_register(REGISTER, tools)
    assert violations == [], violations


def test_a_group_whose_count_disagrees_with_the_registry_is_refused():
    payload = copy.deepcopy(REGISTER)
    payload["inventory"]["tool_metrics"]["groups"][0]["count"] = 142
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert _kinds(violations) == ["group_count_disagrees"]


def test_a_hand_set_value_calling_itself_computed_is_refused():
    """Nothing is labelled to make the build green."""
    payload = copy.deepcopy(REGISTER)
    group = payload["inventory"]["tool_confidence_score"]["groups"][0]
    group["state"] = "computed"
    group["source"] = {"computation": "engine/tally.py:value"}
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert "label_disagrees_with_the_fact" in _kinds(violations)


def test_a_group_that_says_none_without_the_date_it_was_frozen_is_refused():
    payload = copy.deepcopy(REGISTER)
    payload["inventory"]["tool_metrics"]["groups"][0].pop("frozen_at")
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert "group_without_provenance" in _kinds(violations)


def test_a_group_that_says_computed_and_names_nothing_in_the_tree_is_refused():
    payload = copy.deepcopy(REGISTER)
    group = payload["inventory"]["tool_metrics"]["groups"][0]
    group["state"] = "computed"
    group["source"] = {"computation": "engine/nowhere.py:metrics"}
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert "group_without_provenance" in _kinds(violations)


# --------------------------------------------------------------------------
# The types, and what each one has to carry
# --------------------------------------------------------------------------
def test_a_computed_claim_that_names_nothing_in_the_tree_is_refused():
    payload = copy.deepcopy(REGISTER)
    payload["claims"].append({"id": "benchmark_recall", "where": "the benchmark page",
                              "state": "computed",
                              "source": {"computation": "engine/nowhere.py:recall"}})
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert "claim_without_provenance" in _kinds(violations)


def test_a_computed_claim_that_names_a_real_symbol_passes():
    payload = copy.deepcopy(REGISTER)
    payload["claims"].append({"id": "registry_records", "where": "the listing header",
                              "state": "computed",
                              "source": {"computation": "engine.tally:value"}})
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert violations == [], violations


def test_a_decision_claim_without_a_date_is_refused():
    payload = copy.deepcopy(REGISTER)
    payload["claims"].append({"id": "the_cut", "where": "the listing header",
                              "state": "decision",
                              "source": {"path": "docs/TOOL_CONSOLIDATION.md",
                                         "decided_by": "owner"}})
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert "claim_without_provenance" in _kinds(violations)
    assert any("no date" in violation["detail"] for violation in violations)


def test_a_decision_claim_with_a_path_a_date_and_a_name_passes():
    payload = copy.deepcopy(REGISTER)
    payload["claims"].append({"id": "the_cut", "where": "the listing header",
                              "state": "decision",
                              "source": {"path": "docs/TOOL_CONSOLIDATION.md",
                                         "date": "2026-12-20", "decided_by": "owner"}})
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert violations == [], violations


def test_a_quote_without_the_date_it_was_read_is_refused():
    payload = copy.deepcopy(REGISTER)
    payload["claims"].append({"id": "program_count", "where": "the programs page",
                              "state": "quote",
                              "source": {"ref": "https://hackerone.com/opportunities/all"}})
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert "claim_without_provenance" in _kinds(violations)


def test_a_quote_with_its_source_and_the_date_it_was_read_passes():
    payload = copy.deepcopy(REGISTER)
    payload["claims"].append({"id": "program_count", "where": "the programs page",
                              "state": "quote",
                              "source": {"ref": "https://hackerone.com/opportunities/all",
                                         "read_at": "2026-12-23"}})
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert violations == [], violations


def test_a_number_that_arrives_as_none_is_refused():
    """`none` records the debt that is already here; it is not a way in."""
    payload = copy.deepcopy(REGISTER)
    payload["claims"].append({"id": "benchmark_recall", "where": "the benchmark page",
                              "state": "none", "frozen_at": "2026-12-23",
                              "would_need": "a measurement"})
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert _kinds(violations) == ["new_number_without_provenance"]


def test_a_claim_that_does_not_say_where_it_shows_is_refused():
    payload = copy.deepcopy(REGISTER)
    payload["claims"].append({"id": "registry_records", "where": "",
                              "state": "computed",
                              "source": {"computation": "engine.tally:value"}})
    violations, _totals = register_module.check_register(payload, TOOLS)
    assert _kinds(violations) == ["claim_without_place"]


# --------------------------------------------------------------------------
# The record rule: a script is recorded, in its own header and in the manifest
# --------------------------------------------------------------------------
def _manifest(entry):
    return {"what_this_is": "test", "scripts": [entry] if entry else []}


def _entry(**overrides):
    entry = {
        "id": "a_script",
        "file": "a_script.py",
        "problem": "a problem",
        "input": "an input",
        "output": "an output",
        "date": "2026-12-23",
        "evidence": "the evidence",
    }
    entry.update(overrides)
    return entry


GOOD_SCRIPT = '''#!/usr/bin/env python3
"""A script that solved something.

Problem: a problem

Input: an input

Output: an output

Date: 2026-12-23

Evidence: the evidence
"""
print("ok")
'''


def test_a_recorded_script_with_its_header_passes(tmp_path):
    (tmp_path / "a_script.py").write_text(GOOD_SCRIPT, encoding="utf-8")
    assert register_module.check_records(str(tmp_path), _manifest(_entry())) == []


def test_a_script_without_a_header_is_refused(tmp_path):
    (tmp_path / "a_script.py").write_text('"""Just a docstring."""\nprint(1)\n', encoding="utf-8")
    violations = register_module.check_records(str(tmp_path), _manifest(_entry()))
    assert _kinds(violations) == ["header_missing"]


def test_a_script_with_no_manifest_entry_is_refused(tmp_path):
    (tmp_path / "a_script.py").write_text(GOOD_SCRIPT, encoding="utf-8")
    violations = register_module.check_records(str(tmp_path), _manifest(None))
    assert _kinds(violations) == ["unrecorded_script"]


def test_a_manifest_that_disagrees_with_the_script_is_refused(tmp_path):
    (tmp_path / "a_script.py").write_text(GOOD_SCRIPT, encoding="utf-8")
    violations = register_module.check_records(str(tmp_path),
                                               _manifest(_entry(evidence="something else")))
    assert _kinds(violations) == ["record_disagrees"]


def test_a_manifest_entry_with_no_script_is_refused(tmp_path):
    violations = register_module.check_records(str(tmp_path), _manifest(_entry()))
    assert _kinds(violations) == ["record_without_script"]


# --------------------------------------------------------------------------
# The command: a refusal is exit 1, an unreadable input is exit 2
# --------------------------------------------------------------------------
def test_the_command_passes_the_committed_tree(capsys):
    assert register_module.main([]) == 0
    assert "171 carrying a metrics vector" in capsys.readouterr().out


def test_the_command_exits_one_when_a_record_gains_an_unregistered_number(tmp_path, capsys):
    payload = {"tools": _with_new_record(confidence_score=77)}
    path = tmp_path / "tools.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert register_module.main(["--tools", str(path)]) == 1
    assert "unregistered_number" in capsys.readouterr().err


def test_the_command_exits_two_when_the_registry_cannot_be_read(tmp_path):
    assert register_module.main(["--tools", str(tmp_path / "missing.json")]) == 2


# --------------------------------------------------------------------------
# The build, seen to fail: the step CI runs, against a tree that gained a number
# --------------------------------------------------------------------------
REGISTER_SCRIPT = os.path.join(ROOT, "hunt-scripts", "interface_claims_register.py")


def _run_register(*args):
    return subprocess.run([sys.executable, REGISTER_SCRIPT, *args],
                          cwd=ROOT, capture_output=True, text=True)


def test_the_command_the_workflow_runs_passes_the_committed_tree():
    completed = _run_register()
    assert completed.returncode == 0, completed.stderr
    assert "171 carrying a metrics vector" in completed.stdout


def test_the_build_fails_when_a_new_number_arrives_without_provenance(tmp_path):
    """A new unsourced number, through the exact command the workflow runs: exit 1.

    Not a unit test of the checker: this writes a tools.json that gained one
    record carrying a vector no group covers, runs the CI step against it, and
    reads the status the build would read.
    """
    payload = {"tools": _with_new_record(
        metrics={"Accuracy": 9, "Coverage": 1, "Ease of Use": 2, "Speed": 3, "Stealth": 4})}
    path = tmp_path / "tools.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    completed = _run_register("--tools", str(path))
    assert completed.returncode == 1, completed.stdout
    # Exact, not a substring: a renamed or disabled rule must not read as this one.
    assert "REFUSED  unregistered_number  a_new_tool" in completed.stderr, completed.stderr
