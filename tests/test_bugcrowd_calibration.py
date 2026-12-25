# -*- coding: utf-8 -*-
"""The calibration counter: three on the program, not three per run.

The number in the chat is three, and the rule is stricter than the number: the count
belongs to the program, it does not reset when a run starts, and what enters it is the
submission that came back unconfirmed or invalid - not the finding that was correct.
These tests are the faces of that, one per way the count can be wrong: a count that
resets, a correct finding that increments it, a reset with nobody's name on it, a number
with no rows behind it, and a limit crossed without the run saying what review it needs.
"""
from __future__ import annotations

import json
import os
import sys

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from engine import bugcrowd_calibration, bugcrowd_conduct, pipeline  # noqa: E402


def _batch(count=1, attested=True):
    answers = ({"human_reviewed": True, "ai_used": True, "confidentiality_kept": True}
               if attested else None)
    return [{"finding_id": "finding-%d" % index, "attestation": answers}
            for index in range(count)]


def test_the_limit_is_three_and_the_note_says_why_it_is_not_ten(tmp_path):
    state = bugcrowd_calibration.counter("acme", str(tmp_path))
    assert state["limit"] == 3
    assert state["count"] == 0
    assert "ten" in state["limit_note"] and "penalty threshold" in state["limit_note"]
    assert state["resets_per_run"] is False


def test_three_unconfirmed_across_three_runs_stop_the_fourth(tmp_path):
    """The count does not reset when a run starts. Three runs, one each, and the fourth
    does not start at zero."""
    directory = str(tmp_path)
    for index in range(3):
        after = bugcrowd_calibration.record_outcome(
            "acme", "unconfirmed", "submission-%d" % index, run_id="run-%d" % index,
            directory=directory)
        assert after["count"] == index + 1
        verdict = bugcrowd_calibration.run_verdict(_batch(1), program="acme",
                                                   directory=directory)
        if index < 2:
            assert verdict["status"] == bugcrowd_conduct.ALLOWED
    assert after["state"] == "review_required"
    blocked = bugcrowd_calibration.run_verdict(_batch(1), program="acme", directory=directory)
    assert blocked["status"] == bugcrowd_conduct.BLOCKED
    assert blocked["reason"] == bugcrowd_calibration.REASON_REVIEW_REQUIRED
    assert "record_review()" in blocked["message"]
    assert blocked["calibration"]["count"] == 3


def test_a_batch_that_would_cross_the_limit_stops_and_names_the_review(tmp_path):
    directory = str(tmp_path)
    bugcrowd_calibration.record_outcome("acme", "invalid", "submission-0", directory=directory)
    bugcrowd_calibration.record_outcome("acme", "invalid", "submission-1", directory=directory)
    verdict = bugcrowd_calibration.run_verdict(_batch(2), program="acme", directory=directory)
    assert verdict["status"] == bugcrowd_conduct.BLOCKED
    assert verdict["reason"] == bugcrowd_calibration.REASON_REVIEW_REQUIRED
    assert "2 to 4" in verdict["message"]
    assert "documented review" in verdict["message"]


def test_a_correct_finding_is_recorded_and_does_not_enter_the_counter(tmp_path):
    directory = str(tmp_path)
    after = bugcrowd_calibration.record_outcome(
        "acme", "accepted", "submission-ok", finding_id="finding-1", directory=directory)
    assert after["count"] == 0
    assert [entry["submission_id"] for entry in after["not_counted"]] == ["submission-ok"]
    assert after["not_counted"][0]["counts"] is False


def test_an_outcome_the_ledger_cannot_classify_is_refused(tmp_path):
    with pytest.raises(ValueError) as refused:
        bugcrowd_calibration.record_outcome("acme", "probably fine", "submission-0",
                                            directory=str(tmp_path))
    assert bugcrowd_calibration.REASON_OUTCOME_UNKNOWN in str(refused.value)


def test_a_review_clears_the_count_and_keeps_the_rows_it_cleared(tmp_path):
    directory = str(tmp_path)
    for index in range(3):
        bugcrowd_calibration.record_outcome("acme", "invalid", "submission-%d" % index,
                                            directory=directory)
    after = bugcrowd_calibration.record_review(
        "acme", "Nour", "the two IDOR reports were the same endpoint read twice; the third was "
        "a rate-limit report with no second account",
        ["submission-0", "submission-1", "submission-2"], directory=directory)
    assert after["count"] == 0
    assert after["state"] == "open"
    assert after["last_review"]["reviewed_by"] == "Nour"
    assert after["last_review"]["count_before"] == 3
    # The rows are still there: the count went to zero because a review says so, not
    # because the entries were deleted.
    ledger = bugcrowd_calibration.load("acme", directory)
    assert len(ledger["entries"]) == 3
    assert len(ledger["reviews"]) == 1


def test_a_review_with_no_name_or_no_note_is_refused(tmp_path):
    directory = str(tmp_path)
    bugcrowd_calibration.record_outcome("acme", "invalid", "submission-0", directory=directory)
    with pytest.raises(ValueError) as refused:
        bugcrowd_calibration.record_review("acme", "", "", [], directory=directory)
    message = str(refused.value)
    assert bugcrowd_calibration.REASON_REVIEW_UNREADABLE in message
    assert "no reviewer" in message and "no note" in message and "no submission ids" in message
    assert bugcrowd_calibration.counter("acme", directory)["count"] == 1


def test_the_count_is_per_program(tmp_path):
    directory = str(tmp_path)
    for index in range(3):
        bugcrowd_calibration.record_outcome("acme", "invalid", "submission-%d" % index,
                                            directory=directory)
    assert bugcrowd_calibration.counter("acme", directory)["count"] == 3
    other = bugcrowd_calibration.counter("other-program", directory)
    assert other["count"] == 0
    assert bugcrowd_calibration.run_verdict(_batch(1), program="other-program",
                                            directory=directory)["status"] == \
        bugcrowd_conduct.ALLOWED


def test_a_batch_with_no_program_is_refused_rather_than_allowed(tmp_path):
    verdict = bugcrowd_calibration.run_verdict(_batch(1), directory=str(tmp_path))
    assert verdict["status"] == bugcrowd_conduct.BLOCKED
    assert verdict["reason"] == bugcrowd_calibration.REASON_PROGRAM_REQUIRED
    assert "does not reset" in verdict["message"]


def test_the_counter_carries_its_rows_and_its_outcome_counts(tmp_path):
    directory = str(tmp_path)
    bugcrowd_calibration.record_outcome("acme", "invalid", "s-1", directory=directory)
    bugcrowd_calibration.record_outcome("acme", "unconfirmed", "s-2", directory=directory)
    bugcrowd_calibration.record_outcome("acme", "accepted", "s-3", directory=directory)
    state = bugcrowd_calibration.counter("acme", directory)
    assert state["count"] == len(state["entries"]) == 2
    assert state["counts_by_outcome"] == {"unconfirmed": 1, "invalid": 1}
    assert state["remaining"] == 1
    assert [entry["submission_id"] for entry in state["entries"]] == ["s-1", "s-2"]


def test_the_state_directory_can_be_pointed_elsewhere(tmp_path, monkeypatch):
    monkeypatch.setenv(bugcrowd_calibration.STATE_DIR_ENV, str(tmp_path / "elsewhere"))
    bugcrowd_calibration.record_outcome("acme", "invalid", "s-1")
    assert os.path.isfile(str(tmp_path / "elsewhere" / "acme.json"))
    assert bugcrowd_calibration.counter("acme")["count"] == 1


def test_the_gate_carries_the_counter_and_stops_the_run_at_the_limit(tmp_path, monkeypatch):
    """The run record has to say what the program stands at: the gate carries the count,
    the limit and the rows, and a program at the limit blocks the gate with the review
    named rather than refusing later and silently."""
    monkeypatch.setenv(bugcrowd_calibration.STATE_DIR_ENV, str(tmp_path))
    # A profile that passes the header check, so the only thing that can block the gate
    # below is the counter: an explicit "no header required" is a decision, not a blank.
    profile = {"program": "acme", "source": {"retrieved_via": "bugcrowd_hacker_api"},
               "bugcrowd": {}, "required_headers": {"explicitly_none": True}}
    answers = {"human_reviewed": True, "ai_used": True, "confidentiality_kept": True}
    gate = pipeline.gate_for(profile, attestation=answers)
    assert gate["bugcrowd"]["calibration"]["count"] == 0
    assert gate["bugcrowd"]["calibration"]["limit"] == 3
    for index in range(3):
        bugcrowd_calibration.record_outcome("acme", "invalid", "s-%d" % index,
                                            directory=str(tmp_path))
    blocked = pipeline.gate_for(profile, attestation=answers)
    assert blocked["status"] == "blocked"
    assert blocked["reason"] == bugcrowd_calibration.REASON_REVIEW_REQUIRED
    assert blocked["bugcrowd"]["calibration"]["count"] == 3
    assert blocked["bugcrowd"]["calibration_stop"]["reason"] == \
        bugcrowd_calibration.REASON_REVIEW_REQUIRED
    assert len(blocked["bugcrowd"]["calibration"]["entries"]) == 3
    # And after a documented review the gate opens again, from the review's date.
    bugcrowd_calibration.record_review("acme", "Nour", "same endpoint, read twice",
                                       ["s-0", "s-1", "s-2"], directory=str(tmp_path))
    reopened = pipeline.gate_for(profile, attestation=answers)
    # Not "allowed": this bare profile leaves other things unstated, which is the gate's
    # own business. What matters here is that the counter no longer blocks it.
    assert reopened["status"] != "blocked"
    assert reopened["bugcrowd"]["calibration"]["count"] == 0
    assert "calibration_stop" not in reopened["bugcrowd"]


def test_the_two_numbers_agree_and_the_config_says_which_is_which():
    """The per-run cap in config/bugcrowd.json and the program limit here are the same
    number for the same reason. If one moves without the other, that is a drift a reader
    would only find in prose - so it fails here instead."""
    config = bugcrowd_conduct.load()
    cap = int(((config.get("enforcement") or {}).get("unvalidated_volume") or {}).get("cap") or 0)
    assert cap == bugcrowd_calibration.LIMIT == 3
    assert "not a budget" in bugcrowd_calibration.LIMIT_NOTE
