# -*- coding: utf-8 -*-
"""The AI record: the answers a platform's conditions ask for, in the run record.

The rule these tests hold: a record that says nothing about AI is not the same
statement as a record that says no AI was used, and a record that says both is
refused rather than resolved in whichever direction suits it.
"""
from __future__ import annotations

import pytest

from engine import ai_assistance, history

FULL = {
    "used": True,
    "when": "2026-12-22T09:10:00Z",
    "how": "the model proposed payload variants; each was sent and read by hand",
    "attestation": {"by": "nour", "directly_discovered": True,
                    "tested": True, "understood": True},
}


def test_a_run_that_used_no_ai_says_so_and_is_complete():
    block = ai_assistance.record(used=False)
    assert block["used"] is False
    assert ai_assistance.problems(block) == []
    assert "no AI was used" in ai_assistance.sentence(block)


def test_a_run_that_used_ai_without_saying_when_or_how_is_incomplete():
    block = ai_assistance.record(used=True)
    assert ai_assistance.problems(block) == ["ai.when", "ai.how", "ai.attestation"]


def test_a_full_record_is_complete():
    block = ai_assistance.record(**FULL)
    assert ai_assistance.problems(block) == []
    assert block["attestation"]["tested"] is True


def test_an_attestation_that_is_not_all_true_is_named_field_by_field():
    block = ai_assistance.record(**dict(FULL, attestation={
        "by": "nour", "directly_discovered": True, "tested": False, "understood": None}))
    assert ai_assistance.problems(block) == ["ai.attestation.tested",
                                             "ai.attestation.understood"]


def test_an_absent_block_is_not_the_statement_that_no_ai_was_used():
    assert ai_assistance.problems(None) == ["ai"]
    assert ai_assistance.problems({}) == ["ai.used"]


def test_a_record_that_says_no_ai_and_then_describes_it_is_refused():
    with pytest.raises(ai_assistance.AiRecordError):
        ai_assistance.record(used=False, when="2026-12-22T09:10:00Z")


def test_a_record_that_does_not_say_whether_ai_was_used_is_refused():
    with pytest.raises(ai_assistance.AiRecordError):
        ai_assistance.record(used="yes")


def test_an_attestation_that_is_not_a_boolean_is_refused():
    with pytest.raises(ai_assistance.AiRecordError):
        ai_assistance.record(**dict(FULL, attestation={
            "by": "nour", "directly_discovered": "yes", "tested": True,
            "understood": True}))


def test_the_run_record_carries_the_block_rather_than_a_log_line():
    run = history.make_run(program="acme", target="app.example.com", route="smart_scan",
                           at="2026-12-22T09:10:00Z", verdict="found",
                           ai=ai_assistance.record(**FULL))
    assert run["ai"]["used"] is True
    assert run["ai"]["attestation"]["by"] == "nour"
    assert "when and how" in ai_assistance.sentence(run["ai"])
