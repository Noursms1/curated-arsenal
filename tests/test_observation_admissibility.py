# -*- coding: utf-8 -*-
"""Admissibility is not the verdict.

The defect this file guards: a real finding on a target the program will not
accept being recorded as `not_supported`. The vulnerability is not less real
because the scope does not cover it, and saying so loses the researcher's trust
in one sentence.
"""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.observation import admissibility, canonical, claims  # noqa: E402


def verdict(state, **extra):
    record = {"state": state, "reason": extra.get("reason")}
    if state == claims.SUPPORTED:
        record["link"] = {"run_id": "run_1", "evidence_set_hash": canonical.digest({"a": 1})}
    return record


def test_an_out_of_scope_target_is_ineligible_not_unsupported():
    record = admissibility.ineligible("out_of_scope", detail="staging.example is not listed")
    assert record["state"] == admissibility.INELIGIBLE
    assert "not an entry" in record["sentence"]
    assert record["state"] != "not_supported"


def test_the_two_records_meet_beside_each_other():
    combined = admissibility.beside(verdict(claims.CANNOT_DETERMINE, reason="no_run"),
                                    admissibility.ineligible("out_of_scope"))
    assert combined["verdict"]["state"] == claims.CANNOT_DETERMINE
    assert combined["admissibility"]["state"] == admissibility.INELIGIBLE


def test_admissibility_cannot_produce_an_unsupported_verdict():
    with pytest.raises(admissibility.AdmissibilityIsNotVerdict):
        admissibility.beside(verdict(claims.NOT_SUPPORTED, reason="class_ineligible"),
                             admissibility.ineligible("class_ineligible"))


def test_an_inadmissible_claim_cannot_be_supported():
    with pytest.raises(admissibility.AdmissibilityIsNotVerdict):
        admissibility.beside(verdict(claims.SUPPORTED), admissibility.refused("automation_forbidden"))


def test_an_eligible_claim_is_not_a_supported_verdict():
    """The program allowing the work says nothing about whether the effect was seen."""
    combined = admissibility.beside(verdict(claims.CANNOT_DETERMINE, reason="no_run"),
                                    admissibility.eligible(scope="api.example.com"))
    assert combined["verdict"]["state"] == claims.CANNOT_DETERMINE
    assert combined["admissibility"]["state"] == admissibility.ELIGIBLE


def test_a_blocking_record_carries_a_named_reason_and_an_eligible_one_does_not():
    assert admissibility.verify(admissibility.refused("out_of_scope")) == []
    broken = admissibility.eligible()
    broken["reason"] = "out_of_scope"
    assert admissibility.verify(broken)


def test_the_explanation_quotes_the_program_rather_than_summarising_it():
    record = admissibility.ineligible(
        "class_ineligible", quote="Social engineering", section="Out of scope")
    assert 'The policy says: "Social engineering"' in admissibility.explain(record)
