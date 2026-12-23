# -*- coding: utf-8 -*-
"""The recorded run against the suite this tree collects: a short green is refused.

The failure this answers happened on 2026-12-23: nine commits went to `main` on a local
green of 125 tests that were five files, and a test outside those five failed on both
interpreters. The count is the part that can be compared, so the runner writes it down
and this check compares it with what the tree collects now. Both faces are here: a short
record is refused, a whole one is accepted, and an absent one is refused rather than
read as "no news".
"""
from __future__ import annotations

import importlib.util
import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import preflight  # noqa: E402


def _module(name, path):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


preflight_cli = _module("preflight_cli_suite", "scripts/preflight.py")
presubmit = _module("presubmit_suite", "scripts/presubmit.py")

JUNIT = """<?xml version="1.0" encoding="utf-8"?>
<testsuites>
  <testsuite name="pytest" tests="%d">
%s
  </testsuite>
</testsuites>
"""


def _junit(path, count):
    cases = "\n".join('    <testcase classname="c" name="t%d" />' % number
                      for number in range(count))
    path.write_text(JUNIT % (count, cases), encoding="utf-8")
    return str(path)


# --------------------------------------------------------------------------
# The comparison
# --------------------------------------------------------------------------
def test_a_short_run_is_refused_and_says_how_many_never_ran():
    record = {"reported": 125, "selection": ["tests"], "commit": "abc"}
    result = preflight.suite_coverage(record, 700)
    assert result["state"] == preflight.REFUSED
    assert "125" in result["detail"] and "700" in result["detail"]
    assert "575" in result["detail"]


def test_a_run_that_reported_the_whole_suite_is_accepted():
    record = {"reported": 700, "selection": ["tests"]}
    result = preflight.suite_coverage(record, 700)
    assert result["state"] == preflight.OK
    assert result["reported"] == 700 and result["collected"] == 700


def test_no_record_is_a_refusal_not_an_absent_answer():
    """Silence is the failure this row exists for, so it cannot be the quiet answer."""
    result = preflight.suite_coverage(None, 700)
    assert result["state"] == preflight.REFUSED
    assert preflight.RECORD_NAME in result["detail"]
    assert "presubmit" in result["detail"]


def test_a_record_from_another_tree_is_refused():
    result = preflight.suite_coverage({"reported": 900, "selection": ["tests"]}, 700)
    assert result["state"] == preflight.REFUSED
    assert "different tree" in result["detail"]


def test_a_selection_that_is_not_the_suite_is_refused():
    record = {"reported": 125, "selection": ["tests/test_program_brief.py"]}
    result = preflight.suite_coverage(record, 125)
    assert result["state"] == preflight.REFUSED
    assert "selection" in result["detail"]
    assert "tests/test_program_brief.py" in result["detail"]


def test_a_record_without_a_count_is_refused():
    assert preflight.suite_coverage({"selection": ["tests"]}, 700)["state"] == preflight.REFUSED
    assert preflight.suite_coverage({"reported": 0, "selection": ["tests"]}, 700)["state"] == \
        preflight.REFUSED


def test_a_collection_that_cannot_be_read_is_unknown_not_a_pass():
    assert preflight.suite_coverage({"reported": 700, "selection": ["tests"]}, None)["state"] == \
        preflight.UNKNOWN


# --------------------------------------------------------------------------
# The count both sides come from
# --------------------------------------------------------------------------
def test_the_count_is_read_from_a_junit_report(tmp_path):
    path = _junit(tmp_path / "r.xml", 3)
    assert preflight.junit_test_count(path) == 3


def test_a_missing_or_unreadable_report_has_no_count(tmp_path):
    assert preflight.junit_test_count(str(tmp_path / "absent.xml")) is None
    bad = tmp_path / "bad.xml"
    bad.write_text("not xml", encoding="utf-8")
    assert preflight.junit_test_count(str(bad)) is None


# --------------------------------------------------------------------------
# The runner that writes the record
# --------------------------------------------------------------------------
def test_the_record_carries_what_ran_and_what_it_selected(tmp_path):
    path = tmp_path / "record.json"
    presubmit._write_record(str(path), 42, ["tests"], "abc123")
    record = json.loads(path.read_text(encoding="utf-8"))
    assert record["reported"] == 42
    assert record["selection"] == ["tests"]
    assert record["commit"] == "abc123"
    assert "preflight" in record["what_this_is"]


def test_a_failed_run_leaves_no_record_behind(tmp_path, monkeypatch):
    """A green from an earlier run must not survive the red run that followed it."""
    path = tmp_path / "record.json"
    presubmit._write_record(str(path), 42, ["tests"], "abc123")

    class _Failed:
        returncode = 1

    monkeypatch.setattr(presubmit.subprocess, "run", lambda *a, **k: _Failed())
    code = presubmit.main(["--record", str(path), "--tests", "tests"])
    assert code == 1
    assert not path.exists()


# --------------------------------------------------------------------------
# The command: an absent record exits 1, not 2
# --------------------------------------------------------------------------
def test_the_command_refuses_when_no_run_is_recorded(tmp_path):
    collected = _junit(tmp_path / "collected.xml", 700)
    record = tmp_path / "absent.json"
    assert preflight_cli.main(["suite", "--record", str(record),
                               "--junit", collected]) == 1


def test_the_command_passes_a_record_that_covers_the_suite(tmp_path):
    collected = _junit(tmp_path / "collected.xml", 700)
    record = tmp_path / "record.json"
    presubmit._write_record(str(record), 700, ["tests"], "abc123")
    assert preflight_cli.main(["suite", "--record", str(record),
                               "--junit", collected]) == 0


def test_the_trees_count_is_the_sum_of_what_the_collection_printed():
    output = "tests/test_alpha.py: 3\ntests/test_beta.py: 4\n\nno tests ran in 0.1s\n"
    assert preflight.collected_from_output(output) == 7


def test_an_unreadable_collection_has_no_count():
    assert preflight.collected_from_output("") is None
    assert preflight.collected_from_output(None) is None
    assert preflight.collected_from_output("ERROR: file or directory not found: tests") is None
