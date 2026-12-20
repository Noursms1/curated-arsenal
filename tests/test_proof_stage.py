# -*- coding: utf-8 -*-
"""Detection is a candidate; impact is the finding; the ceiling is code."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import proof  # noqa: E402

PAIR = {"request": "GET /?q=1 HTTP/1.1", "response": "HTTP/1.1 200 OK"}
IMPACT = {"request": "GET /?q=<script>alert(1)</script> HTTP/1.1", "response": "HTTP/1.1 200 OK"}


def test_detection_alone_is_not_proof():
    result = proof.judge(kind="reflected_xss", pair=PAIR)
    assert result["state"] == proof.CANNOT_PROVE
    assert "detection only" in result["reason"]


def test_a_visual_effect_without_a_render_is_not_proof():
    result = proof.judge(kind="stored_xss", pair=PAIR, impact=IMPACT)
    assert result["state"] == proof.CANNOT_PROVE
    assert "visual" in result["reason"]


def test_pair_impact_and_render_is_proof():
    result = proof.judge(kind="stored_xss", pair=PAIR, impact=IMPACT,
                         rendered="/downloads/proof.png")
    assert result["state"] == proof.PROVEN
    assert result["pair"] is PAIR and result["impact"] is IMPACT
    assert result["rendered"] == "/downloads/proof.png"


def test_a_proof_that_would_write_is_refused_before_it_runs():
    result = proof.judge(kind="stored_xss", pair=PAIR, impact=IMPACT,
                         rendered="/downloads/proof.png",
                         plan={"writes": True})
    assert result["state"] == proof.BLOCKED_BY_POLICY
    assert "read" in result["reason"]


def test_persistence_and_bulk_data_are_both_refused():
    assert proof.policy_check({"creates_persistent": True})["allowed"] is False
    assert proof.policy_check({"bulk_data": True})["allowed"] is False
    assert proof.policy_check({"escalates": True})["allowed"] is False
    assert proof.policy_check({"reads": True})["allowed"] is True


def test_a_non_visual_kind_does_not_need_a_render():
    result = proof.judge(kind="idor", pair=PAIR, impact=IMPACT)
    assert result["state"] == proof.PROVEN


def test_only_proven_may_be_counted_as_a_finding():
    assert proof.countable(proof.PROVEN) is True
    for state in (proof.CANNOT_PROVE, proof.BLOCKED_BY_POLICY, proof.CANDIDATE, "", None):
        assert proof.countable(state) is False, state
