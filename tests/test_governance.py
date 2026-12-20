import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from engine import test_governance as tg

HASH = "b" * 64


def complete_contract(test):
    test = dict(test)
    test["contract"] = {
        "program_id": "creditkarma",
        "authorization_source": "hackerone:creditkarma policy 2026-12-20",
        "access_method": "claim credentials, two sets, no signup",
        "objective": "does object A answer to account B",
        "positive_control": "our own object with our own session",
        "negative_control": "our own object anonymously",
        "expected_evidence": "three statuses and three bodies with hashes",
        "interpretation": "200 for B means the isolation failed",
        "stop_condition": "first 403 on our own object, or any captcha",
        "acceptance_criteria": "B reads A's object with a marker that only A set",
    }
    test["evidence_chain"] = {
        "program_and_scope": "creditkarma / *.creditkarma.com",
        "policy_version": "2026-12-20",
        "account_identity": "hackerone-claim-a / hackerone-claim-b (no secrets stored)",
        "tested_at": "2026-12-20T09:00:00Z",
        "request_and_response": {"sha256": HASH, "redacted": True},
        "control_results": {"positive": "fired", "negative": "silent"},
        "decision_reason": None,
    }
    return test


def test_nothing_runs_until_all_ten_fields_are_present():
    test = tg.new_test("creditkarma")
    out = tg.can_start(test)
    assert out["can_start"] is False
    assert len(out["missing"]) == 10


def test_a_complete_contract_still_needs_authorization():
    test = complete_contract(tg.new_test("creditkarma"))
    test["state"] = tg.TEST_CONTRACT_READY
    out = tg.can_start(test)
    assert out["can_start"] is False and "not AUTHORIZED" in out["reason"]
    test["state"] = tg.AUTHORIZED
    assert tg.can_start(test)["can_start"] is True


def test_the_lifecycle_runs_in_order_and_refuses_skips():
    test = complete_contract(tg.new_test("creditkarma"))
    assert tg.advance(test, tg.VALIDATED)["ok"] is False
    test["authorization_review"] = {"quotes": ["Horizontal privilege escalation"], "decision": "class explicit"}
    test["owner_approval"] = {"asked": True, "approved": True, "by": "user", "at": "2026-12-20T09:00:00Z"}
    for state in (tg.ACCESS_DOCUMENTED, tg.TEST_CONTRACT_READY, tg.POLICY_VERIFIED,
                  tg.OWNER_APPROVAL, tg.AUTHORIZED, tg.TESTED, tg.EVIDENCE_CAPTURED):
        res = tg.advance(test, state)
        assert res["ok"] is True, res["reason"]
        test = res["test"]
    assert test["state"] == tg.EVIDENCE_CAPTURED


def test_an_incomplete_evidence_chain_stops_the_test_before_validation():
    test = complete_contract(tg.new_test("creditkarma"))
    test["state"] = tg.TESTED
    test["evidence_chain"]["request_and_response"] = None
    out = tg.advance(test, tg.EVIDENCE_CAPTURED)
    assert out["ok"] is False and "request_and_response" in out["reason"]


def test_inconclusive_is_not_a_rejection_and_the_rate_keeps_them_apart():
    tests = [{"state": tg.ACCEPTED}, {"state": tg.REJECTED}, {"state": tg.INCONCLUSIVE},
             {"state": tg.VALIDATED}, {"state": tg.TESTED}]
    out = tg.counters(tests)
    assert out["accepted"] == 1 and out["rejected"] == 1 and out["inconclusive"] == 1
    assert out["undecided"] == 2
    assert abs(out["acceptance_rate"] - 0.5) < 1e-9


def test_a_decision_needs_its_reason():
    test = complete_contract(tg.new_test("creditkarma"))
    test["state"] = tg.VALIDATED
    out = tg.advance(test, tg.INCONCLUSIVE)
    assert out["ok"] is False and "decision reason" in out["reason"]
    test["evidence_chain"]["decision_reason"] = "the second account never answered, so nothing is settled"
    out = tg.advance(test, tg.INCONCLUSIVE)
    assert out["ok"] is True and out["test"]["state"] == tg.INCONCLUSIVE


def test_the_contract_fields_are_the_ten_the_user_named():
    assert tg.CONTRACT_FIELDS == (
        "program_id", "authorization_source", "access_method", "objective",
        "positive_control", "negative_control", "expected_evidence",
        "interpretation", "stop_condition", "acceptance_criteria")
    assert len(tg.EVIDENCE_CHAIN) == 7


def test_authorized_in_one_step_still_needs_a_complete_contract_and_the_owner():
    test = tg.new_test("creditkarma")
    assert tg.advance(test, tg.AUTHORIZED)["ok"] is False
    test = complete_contract(test)
    assert tg.advance(test, tg.AUTHORIZED)["ok"] is False
    test["owner_approval"] = {"asked": True, "approved": True, "by": "user"}
    assert tg.advance(test, tg.AUTHORIZED)["ok"] is True


def test_validated_needs_both_controls_to_have_passed():
    test = complete_contract(tg.new_test("creditkarma"))
    test["state"] = tg.EVIDENCE_CAPTURED
    test["evidence_chain"]["control_results"] = {"positive": "fired", "negative": "fired too"}
    out = tg.advance(test, tg.VALIDATED, evidence={})
    assert out["ok"] is False and "negative control" in out["reason"]


def test_accepted_needs_reproducibility_and_scope_verified():
    test = complete_contract(tg.new_test("creditkarma"))
    test["state"] = tg.VALIDATED
    test["evidence_chain"]["request_and_response"] = {"redacted": True}
    assert tg.advance(test, tg.ACCEPTED)["ok"] is False
    test["evidence_chain"]["request_and_response"] = {"sha256": HASH, "redacted": True}
    test["evidence_chain"]["program_and_scope"] = "creditkarma"
    assert tg.advance(test, tg.ACCEPTED)["ok"] is False
    test["evidence_chain"]["program_and_scope"] = {"asset": "creditkarma.com",
                                                 "authorization": "hackerone:creditkarma"}
    test["evidence_chain"]["decision_reason"] = "B read A's marker"
    assert tg.advance(test, tg.ACCEPTED)["ok"] is True


def test_a_fixed_false_positive_is_counted_as_a_detection_improvement_not_a_finding():
    tests = [{"state": tg.ACCEPTED},
             {"kind": tg.DETECTION_IMPROVEMENT, "state": tg.REJECTED},
             {"kind": tg.DETECTION_IMPROVEMENT, "state": tg.REJECTED}]
    out = tg.counters(tests)
    assert out["detection_improvements"] == 2
    assert out["accepted"] == 1
    assert "counted apart from findings" in out["sentence"]


def test_the_sequence_carries_policy_verified_and_owner_approval():
    assert tg.STATES.index(tg.POLICY_VERIFIED) == tg.STATES.index(tg.TEST_CONTRACT_READY) + 1
    assert tg.STATES.index(tg.OWNER_APPROVAL) == tg.STATES.index(tg.POLICY_VERIFIED) + 1
    assert tg.VALIDATED == "EVIDENCE_VALIDATED"


def test_policy_verified_needs_a_quoted_permission():
    test = complete_contract(tg.new_test("creditkarma"))
    test["state"] = tg.TEST_CONTRACT_READY
    assert tg.advance(test, tg.POLICY_VERIFIED)["ok"] is False
    test["authorization_review"] = {"quotes": ["Horizontal privilege escalation"], "decision": "class explicit"}
    assert tg.advance(test, tg.POLICY_VERIFIED)["ok"] is True


def test_approving_the_plan_is_not_authorisation_to_execute():
    test = complete_contract(tg.new_test("creditkarma"))
    test["authorization_review"] = {"quotes": ["q"], "decision": "d"}
    test["state"] = tg.OWNER_APPROVAL
    assert tg.advance(test, tg.AUTHORIZED)["ok"] is False
    test["owner_approval"] = {"asked": True, "approved": False}
    assert tg.advance(test, tg.AUTHORIZED)["ok"] is False
    test["owner_approval"] = {"asked": True, "approved": True, "by": "user", "at": "2026-12-20T09:00:00Z"}
    assert tg.advance(test, tg.AUTHORIZED)["ok"] is True


def test_a_change_in_policy_accounts_or_scope_drops_the_state_back():
    fp = tg.fingerprint("policy text", ["a", "b"], ["creditkarma.com"])
    test = {"state": tg.AUTHORIZED, "fingerprint": fp, "history": []}
    same = tg.invalidate_if_changed(test, policy_text="policy text", accounts=["a", "b"], scope=["creditkarma.com"])
    assert same["changed"] is False and same["state"] == tg.AUTHORIZED
    moved = tg.invalidate_if_changed(test, policy_text="policy text", accounts=["a", "b", "c"], scope=["creditkarma.com"])
    assert moved["changed"] is True and moved["state"] == tg.POLICY_VERIFIED
    scope_moved = tg.invalidate_if_changed(test, policy_text="new policy", accounts=["a", "b"], scope=["creditkarma.com"])
    assert scope_moved["changed"] is True
