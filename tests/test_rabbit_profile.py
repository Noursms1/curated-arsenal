"""Rabbit's profile: the constraints are read by the code, not just written down."""

import json
import os

from engine import program_profiles, pipeline

PATH = os.path.join("data", "engagements", "rabbit.json")


def _profile():
    with open(PATH, encoding="utf-8") as handle:
        return json.load(handle)


def test_the_identifier_header_is_the_one_the_policy_asks_for():
    headers = program_profiles.required_headers(_profile())
    assert headers["headers"] == {"X-Bug-Bounty": "nsmso1"}
    assert headers["problems"] == []


def test_the_rate_is_five_requests_per_second():
    assert program_profiles.stated_rate_per_second(_profile()) == 5


def test_the_automation_verdict_is_allowed_with_the_quote_that_says_so():
    verdict = program_profiles.automation_verdict(_profile())
    assert verdict["status"] == "allowed"
    assert "5 requests per second" in verdict["quote"]


def test_the_gate_carries_the_header_and_the_rate_into_a_run():
    gate = pipeline.gate_for(_profile())
    assert gate["status"] == "allowed"
    assert gate["required_headers"] == {"X-Bug-Bounty": "nsmso1"}
    assert gate.get("safe_harbour") is True
    rate = pipeline.rate_for(_profile(), None)
    assert rate["per_second"] == 5


def test_the_hard_limits_are_present_and_named():
    limits = {item["id"] for item in _profile()["hard_limits"]}
    assert {
        "identifier_header",
        "rate",
        "no_heavy_scanners",
        "stop_at_proof",
        "personal_data",
        "marked_data_scope",
        "no_real_orders",
        "no_gained_value",
        "one_issue_per_report",
    } <= limits


def test_every_hard_limit_carries_a_quote_from_the_policy():
    for item in _profile()["hard_limits"]:
        assert item["quote"].strip(), item["id"]
        assert item["section"].strip(), item["id"]
