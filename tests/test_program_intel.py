import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from engine import program_intel as pi


def payload(**kw):
    attrs = {"handle": "acme", "name": "Acme", "currency": "usd", "offers_bounties": True,
             "triage_active": True, "submission_state": "open",
             "started_accepting_at": "2019-01-01T00:00:00Z",
             "submission_eligibility": {"subject_to_signal_requirement": False, "remaining_trial_reports": 3},
             "submission_requirements": {"signal_requirement": 0.0},
             "credentials_available": False,
             "policy": "We focus on SQL injection and IDOR. Out of scope: clickjacking."}
    attrs.update(kw)
    return {"attributes": attrs}


def test_the_gaps_are_part_of_the_record():
    record = pi.intel(payload())
    assert set(pi.NOT_EXPOSED) <= set(record["not_exposed"])
    assert "bounty_table_by_severity" in record["not_exposed"]
    assert record["expected_value"]["is_money"] is False


def test_named_classes_separates_accepted_from_excluded():
    classes = pi.named_classes("We focus on SQL injection and IDOR. Out of scope: clickjacking and XSS.")
    assert "sql injection" in classes["accepted"] and "idor" in classes["accepted"]
    assert "xss" in classes["excluded"]


def test_a_signal_requirement_lowers_the_score_and_says_so():
    plain = pi.intel(payload())["expected_value"]
    gated = pi.intel(payload(submission_eligibility={"subject_to_signal_requirement": True,
                                                    "remaining_trial_reports": 0}))["expected_value"]
    assert gated["score"] < plain["score"]
    assert any("signal requirement" in r for r in gated["reasons"])
    assert any("no trial reports" in r for r in gated["reasons"])


def test_credentials_and_source_code_raise_the_score():
    plain = pi.intel(payload())
    rich = pi.intel(payload(credentials_available=True),
                    scope_assets=[{"type": "SOURCE_CODE", "asset": "https://github.com/acme/core"}])
    assert rich["expected_value"]["score"] > plain["expected_value"]["score"]
    assert rich["source_code_assets"] == ["https://github.com/acme/core"]


def test_the_ranking_is_by_score_then_handle():
    a = pi.intel(payload(handle="b", offers_bounties=True))
    b = pi.intel(payload(handle="a", offers_bounties=False))
    order = [r["handle"] for r in pi.rank([a, b])]
    assert order[0] == "b"


def test_the_class_to_run_follows_what_the_policy_names():
    record = pi.intel(payload(credentials_available=True))
    assert pi.class_to_run(record)["class"] == "authorization_two_account"
    wild = pi.intel(payload(policy="We accept reports about our web application."),
                    scope_assets=[{"type": "WILDCARD", "asset": "*.acme.com"}])
    assert pi.class_to_run(wild)["class"] == "subdomain_takeover"
    code = pi.intel(payload(policy="We focus on remote code execution. In scope: our source code."),
                    scope_assets=[{"type": "SOURCE_CODE", "asset": "https://github.com/acme/core"}])
    assert pi.class_to_run(code)["class"] == "source_review"
