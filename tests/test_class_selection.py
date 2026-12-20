"""Controls for class selection and the duplicate check.

The point of these tests is the honesty of the labels: a grounded answer must say it is
grounded, an estimate must say it is an estimate, and a question the API cannot answer
must come back as unknown rather than as a guess.
"""

import json
import os

from engine import class_selection as cs


ENTRY = {
    "handle": "example",
    "offers_bounties": True,
    "triage_active": True,
    "classes": {"accepted": ["idor", "xss", "open redirect"], "excluded": ["open redirect"]},
}


def test_control_1_policy_named_classes_are_grounded_and_exclusions_dropped():
    out = cs.choose_classes(ENTRY, "")
    ids = [c["class_id"] for c in out]
    assert ids == ["idor", "xss"]              # open redirect dropped: the policy excludes it
    assert all(c["basis"] == "policy_named_class" for c in out)
    assert all(c["estimate"] is False for c in out)


def test_control_2_no_named_classes_yields_a_labelled_estimate():
    entry = {"handle": "quiet", "offers_bounties": True, "triage_active": False, "classes": {}}
    out = cs.choose_classes(entry, "We receive a large number of low-quality IDOR reports.\n")
    assert len(out) == 1
    assert out[0]["estimate"] is True
    assert out[0]["basis"] == "estimate"
    assert out[0]["saturation_signal"]      # the policy's own words, carried as a signal


def test_control_3_duplicate_check_without_data_says_unknown_not_clean(tmp_path):
    ledger = str(tmp_path / "none.jsonl")
    res = cs.duplicate_check("example", "api.example.com", "idor", ledger_path=ledger)
    assert res["answer"] == "unknown_from_api"
    assert res["basis"] == "none"
    assert "no report history" in res["why"]
    assert "disclosed_reports" in res["api_gaps"]


def test_control_4_our_own_ledger_is_a_fact_and_blocks_a_second_report(tmp_path):
    ledger = tmp_path / "subs.jsonl"
    ledger.write_text(json.dumps({
        "program_id": "example", "asset": "api.example.com", "class_id": "idor",
        "state": "submitted", "at": "2026-12-01T10:00:00Z",
    }) + "\n")
    res = cs.duplicate_check("example", "api.example.com", "idor", ledger_path=str(ledger))
    assert res["answer"] == "duplicate_of_our_own"
    assert res["basis"] == "fact"
    assert res["records"][0]["state"] == "submitted"


def test_a_different_asset_or_class_is_not_a_duplicate(tmp_path):
    ledger = tmp_path / "subs.jsonl"
    ledger.write_text(json.dumps({
        "program_id": "example", "asset": "api.example.com", "class_id": "idor",
    }) + "\n")
    assert cs.duplicate_check("example", "www.example.com", "idor", ledger_path=str(ledger))["answer"] == "unknown_from_api"
    assert cs.duplicate_check("example", "api.example.com", "xss", ledger_path=str(ledger))["answer"] == "unknown_from_api"


def test_the_api_gap_list_is_the_one_measured_from_the_api():
    assert len(cs.API_CANNOT_ANSWER) == 8
    assert "bounty_table_by_severity" in cs.API_CANNOT_ANSWER
    assert "accepted_weakness_classes" in cs.API_CANNOT_ANSWER
