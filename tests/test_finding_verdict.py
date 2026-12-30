# -*- coding: utf-8 -*-
"""A finding's verdict: three words, and each one carries what it rests on.

`confirmed`, `not confirmed`, `cannot determine`. A fourth word is refused rather than
stored, and each verdict carries its evidence, its asset and its reason - a verdict
without an asset is about nothing in particular, and a verdict without a reason is a
word.
"""
from __future__ import annotations

import pytest

from engine import finding_verdict as fv


def test_the_three_words_are_the_whole_vocabulary():
    assert fv.VERDICTS == ("confirmed", "not_confirmed", "cannot_determine")


def test_the_words_a_person_writes_are_stored_in_one_spelling():
    for typed, stored in (("confirmed", fv.CONFIRMED),
                          ("not confirmed", fv.NOT_CONFIRMED),
                          ("cannot determine", fv.CANNOT_DETERMINE),
                          ("can't determine", fv.CANNOT_DETERMINE)):
        record = fv.verdict(typed, asset="https://api.acme.test/", reason="r", evidence=["e"])
        assert record["verdict"] == stored


def test_a_fourth_word_is_refused_and_both_vocabularies_are_named():
    with pytest.raises(fv.VerdictError) as raised:
        fv.verdict("likely", asset="a", reason="r", evidence=["e"])
    message = str(raised.value)
    assert "'likely'" in message
    assert "confirmed" in message and "cannot_determine" in message


def test_a_verdict_without_an_asset_is_refused():
    with pytest.raises(fv.VerdictError):
        fv.verdict("confirmed", asset="  ", reason="r", evidence=["e"])


def test_a_verdict_without_a_reason_is_refused():
    with pytest.raises(fv.VerdictError):
        fv.verdict("confirmed", asset="a", reason="", evidence=["e"])


def test_a_verdict_without_evidence_is_refused():
    with pytest.raises(fv.VerdictError):
        fv.verdict("cannot determine", asset="a", reason="r", evidence=[])


def test_a_verdict_carries_the_asset_the_reason_and_the_evidence():
    record = fv.verdict("confirmed", asset="https://api.acme.test/",
                        reason="the response carried the header absent everywhere else",
                        evidence=[{"request": "GET /", "response": "HTTP/1.1 200"}])
    assert record["asset"] == "https://api.acme.test/"
    assert record["evidence"]


def test_cannot_determine_is_not_a_failure_and_still_carries_evidence():
    record = fv.verdict("cannot determine", asset="a",
                        reason="the control could not be reached, so the absence proves nothing",
                        evidence=["the control request timed out"])
    assert record["verdict"] == fv.CANNOT_DETERMINE
    assert "control" in record["reason"]


def test_check_findings_names_the_position_and_the_problem():
    problems = fv.check_findings([
        {"verdict": "confirmed", "asset": "a", "reason": "r", "evidence": ["e"]},
        {"verdict": "probably", "asset": "", "reason": "", "evidence": []},
    ])
    assert any(problem.startswith("finding 2:") for problem in problems)
    assert not any(problem.startswith("finding 1:") for problem in problems)
    assert len(problems) == 4, "the bad word, the asset, the reason and the evidence"


def test_an_empty_set_of_findings_has_no_problems():
    assert fv.check_findings([]) == []
