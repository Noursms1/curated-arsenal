# -*- coding: utf-8 -*-
"""The detection rate counts every fixture that ran, including the ones it could not answer.

`write_report()` used to compute `positives = tp + fn` and `negatives = fp + tn`, so every
`cannot_determine` and every crash fell out of the denominator and the rate was computed over
the samples the tool happened to answer. At `1b29c30` that hid 5 of 35 samples. These tests hold
the four-outcome accounting and the guard that refuses to write a report at all when a sample has
gone missing from it.
"""
from __future__ import annotations

import importlib.util
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = importlib.util.spec_from_file_location(
    "benchmark", os.path.join(ROOT, "scripts", "benchmark.py"))
benchmark = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(benchmark)

TP, FN, TN, FP = benchmark.TP, benchmark.FN, benchmark.TN, benchmark.FP
CANNOT, FAILED = benchmark.CANNOT, benchmark.FAILED


def results_four_outcomes():
    """One true positive, one true negative, one cannot_determine, one crash: four samples."""
    return {
        "tool_fired": {"version": "1", "status": "green", "sides": 2,
                       "positive_state": TP, "negative_states": [TN]},
        "tool_could_not_answer": {"version": "1", "status": "cannot_determine", "sides": 1,
                                  "positive_state": CANNOT, "negative_states": []},
        "tool_crashed": {"version": "1", "status": "broken", "sides": 1,
                         "positive_state": FAILED, "negative_states": []},
    }


def test_the_report_counts_every_sample_that_ran(tmp_path):
    path = tmp_path / "BENCHMARK.md"
    benchmark.write_report(results_four_outcomes(), str(path), dataset={"positives": 3, "negatives": 1})
    text = path.read_text(encoding="utf-8")

    assert "| true positives | 1 | 3 positives run |" in text
    assert "| false negatives | 0 | 3 positives run |" in text
    assert "| true negatives | 1 | 1 negatives run |" in text
    assert "| false positives | 0 | 1 negatives run |" in text
    assert "| cannot_determine | 1 | 4 samples run |" in text
    assert "| test run failures | 1 | 4 samples run |" in text
    assert "| **samples run** | **4** | **3 positives + 1 negatives** |" in text


def test_the_rates_say_which_samples_they_are_over(tmp_path):
    """Precision and recall stay, labelled, with the excluded count beside them."""
    path = tmp_path / "BENCHMARK.md"
    benchmark.write_report(results_four_outcomes(), str(path), dataset={"positives": 3, "negatives": 1})
    text = path.read_text(encoding="utf-8")
    assert "recall, of classified samples" in text
    assert "precision, of classified samples" in text
    assert "1 of 3, 2 excluded" in text, "recall must say it was computed over 1 of 3 positives"
    # and the rate over every positive run is stated separately
    assert "detection, every positive run | 33.3% | 3 |" in text


def test_a_report_that_lost_a_sample_is_not_written(tmp_path):
    """A state the accounting does not recognise is a sample that vanished from the table."""
    results = results_four_outcomes()
    results["tool_unknown_state"] = {"version": "1", "status": "green", "sides": 1,
                                     "positive_state": "something_new", "negative_states": []}
    path = tmp_path / "BENCHMARK.md"
    with pytest.raises(ValueError) as refused:
        benchmark.write_report(results, str(path))
    assert "does not account for every fixture" in str(refused.value)
    assert not path.exists(), "a partial report must not reach the disk"


def test_a_fixture_is_copied_per_sandbox_not_cached_across_them(monkeypatch, tmp_path):
    """The runner refuses a path outside the sandbox, so a fixture path cached under one work
    directory is a failure under the next. That made `test_taint_flow`'s control depend on
    which test happened to touch the controls first."""
    from engine import controls, runner

    first = tmp_path / "one"
    second = tmp_path / "two"
    monkeypatch.setenv(runner.WORK_DIR_ENV, str(first))
    one = controls.fixture_for("taint_flow")
    monkeypatch.setenv(runner.WORK_DIR_ENV, str(second))
    two = controls.fixture_for("taint_flow")
    assert one != two
    assert two.startswith(str(second)), "the second sandbox must get its own copy"

def test_the_identity_does_not_close_when_the_dataset_is_smaller_than_the_run(tmp_path):
    """completed + run errors + never ran must equal the dataset, or no report is written.

    A run that executes more fixtures than the dataset declares means the dataset and the
    fixtures have drifted apart, and the report refuses rather than printing rates over a
    denominator it cannot reconcile.
    """
    with pytest.raises(ValueError, match="does not account for the dataset"):
        benchmark.write_report(results_four_outcomes(), str(tmp_path / "BENCHMARK.md"),
                               dataset={"positives": 2, "negatives": 1})


def test_every_control_with_a_fixture_is_scheduled_by_the_run():
    """A fixture nothing schedules is invisible in every number the report prints.

    `ssrf_v7` was exactly that: a retired alias with a fixture in `engine/controls.py`
    and no row in `docs/TOOL-MATRIX.md`. The run iterates the matrix, so the fixture was
    never executed, and the published dataset counted a sample that could not run.
    """
    scheduled = set(benchmark.matrix_rows())
    unscheduled = [tool for tool in benchmark.controls.CONTROLS if tool not in scheduled]
    assert not unscheduled, (
        "these controls have a fixture and no row in docs/TOOL-MATRIX.md, so the run never "
        "schedules them: %s" % ", ".join(sorted(unscheduled)))
