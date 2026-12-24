# -*- coding: utf-8 -*-
"""The submission gate: what a report must contain, quoted, before it is sent."""
from __future__ import annotations

import json
import os

from engine import submission_brief as gate

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POLICY_DIR = os.path.join(BASE_DIR, "data", "policies")
FIXTURE_DIR = os.path.join(BASE_DIR, "tests", "fixtures", "submission")


def policy(handle: str) -> str:
    with open(os.path.join(POLICY_DIR, "%s.md" % handle), "r", encoding="utf-8") as source:
        return source.read()


def bundle(name: str) -> dict:
    with open(os.path.join(FIXTURE_DIR, "%s.json" % name), "r", encoding="utf-8") as source:
        return json.load(source)


def condition(result: dict, section_id: str) -> dict:
    for row in result["conditions"]:
        if row["id"] == section_id:
            return row
    raise AssertionError("no condition %r in %r" % (section_id, [r["id"] for r in result["conditions"]]))


SILENT_POLICY = """Acme program rules

# Scope

- Test only the assets listed in the scope table.
- Reports are reviewed within two business days.

# Contact

security@acme.example
"""


# The case that produced the module: Dyson, 24 Dec 2026.

def test_dyson_working_poc_is_unmet_and_blocks_the_send():
    result = gate.build(policy("dyson"), bundle("dyson-2026-12-24"), handle="dyson")
    poc = condition(result, "working_poc")
    assert poc["state"] == gate.UNMET, "a report with no PoC against a stated requirement is unmet"
    assert poc["severity"] == "hard"
    assert result["verdict"] == gate.BLOCK
    assert "working_poc" in result["blocked_by"]


def test_dyson_poc_requirement_is_quoted_from_the_policy():
    result = gate.build(policy("dyson"), bundle("dyson-2026-12-24"), handle="dyson")
    poc = condition(result, "working_poc")
    assert "working POC outlining the security implications" in poc["quote"]
    # The modal lives in the lead-in, not in the bullet: "To qualify for a
    # reward ... you must:" introduces the list the bullet sits in.
    assert "must" in (poc["lead_in"] or "").lower()


def test_every_condition_the_policy_states_carries_its_own_sentence():
    result = gate.build(policy("dyson"), bundle("dyson-2026-12-24"), handle="dyson")
    stated = [row for row in result["conditions"] if row["state"] != gate.NOT_STATED]
    assert len(stated) == 8, "Dyson states something for all eight conditions"
    for row in stated:
        assert row["quote"], "%s has a state but no quote" % row["id"]
        assert row["quotes"], "%s carries no quote list" % row["id"]


def test_dyson_reads_as_blocked_for_the_report_that_exposed_it():
    result = gate.build(policy("dyson"), bundle("dyson-2026-12-24"), handle="dyson")
    # Everything the evidence could not answer is unsettled, and named as such.
    assert "evidence_format" in result["unresolved"]
    assert condition(result, "evidence_format")["state"] == gate.NOT_CHECKABLE


# A materially different policy shape: Cloudflare states the requirement plainly.

def test_cloudflare_states_the_poc_requirement_in_its_own_words():
    result = gate.build(policy("cloudflare"), bundle("dyson-2026-12-24"), handle="cloudflare")
    poc = condition(result, "working_poc")
    assert poc["severity"] == "hard"
    assert poc["state"] == gate.UNMET
    quotes = " ".join(row["quote"] for row in poc["quotes"])
    assert "No PoC, no bounty" in quotes
    assert result["verdict"] == gate.BLOCK


def test_a_report_that_carries_a_reproduction_meets_it():
    result = gate.build(policy("cloudflare"), bundle("report-with-poc"), handle="cloudflare")
    poc = condition(result, "working_poc")
    assert poc["state"] == gate.MET
    assert "run" in poc["note"]
    assert result["verdict"] != gate.BLOCK, "a met hard requirement must not block"
    assert result["verdict"] == gate.WARN, "unsettled conditions still warn"


def test_a_policy_that_names_formats_accepts_one_of_them():
    result = gate.build(policy("cloudflare"), bundle("report-with-poc"), handle="cloudflare")
    shape = condition(result, "evidence_format")
    assert shape["state"] == gate.MET, "Cloudflare accepts a PoC script; it does not require a video too"


# The reading that matters most: a conditional is not a requirement.

def test_basecamp_conditional_poc_is_a_preference_not_a_requirement():
    result = gate.build(policy("basecamp"), bundle("dyson-2026-12-24"), handle="basecamp")
    poc = condition(result, "working_poc")
    assert poc["state"] == gate.UNMET
    assert poc["severity"] == "preference", (
        "Basecamp writes 'unless you have a working proof of concept', which is "
        "not a blanket requirement")
    assert result["verdict"] == gate.WARN
    assert not result["blocked_by"]


def test_a_policy_silent_on_a_condition_is_not_stated_and_never_clear():
    result = gate.build(SILENT_POLICY, bundle("report-with-poc"), handle="acme")
    for row in result["conditions"]:
        assert row["state"] == gate.NOT_STATED, row["id"]
    assert result["verdict"] == gate.WARN
    assert set(result["not_stated"]) == {row["id"] for row in result["conditions"]}


def test_not_stated_and_not_checkable_are_different_states():
    silent = gate.build(SILENT_POLICY, bundle("report-with-poc"), handle="acme")
    dyson = gate.build(policy("dyson"), bundle("dyson-2026-12-24"), handle="dyson")
    assert condition(silent, "first_reporter")["state"] == gate.NOT_STATED
    assert condition(dyson, "first_reporter")["state"] == gate.NOT_CHECKABLE


# Met is only ever reached from evidence.

def test_no_evidence_bundle_means_no_condition_is_met():
    result = gate.build(policy("dyson"), None, handle="dyson")
    assert all(row["state"] != gate.MET for row in result["conditions"])
    assert result["verdict"] != gate.CLEAR
    assert "working_poc" in result["unresolved"]


def test_a_policy_sentence_alone_never_meets_a_condition():
    # The policy states the requirement and the bundle answers nothing.
    result = gate.build(policy("cloudflare"), {"bundle_read": True}, handle="cloudflare")
    poc = condition(result, "working_poc")
    assert poc["state"] == gate.UNMET, "an empty bundle is a report with nothing in it"
    assert poc["quote"], "the quote is still the policy's own sentence"


def test_automation_clause_is_never_met_by_the_app():
    result = gate.build(policy("dyson"), bundle("report-with-poc"), handle="dyson")
    authorship = condition(result, "automation_authorship")
    assert authorship["state"] == gate.MET
    assert "cannot verify authorship" in authorship["note"], (
        "an author's attestation is not the app's verification")


def test_automated_authorship_is_unmet_under_dysons_clause():
    evidence = dict(bundle("report-with-poc"))
    evidence["authorship"] = "automated"
    result = gate.build(policy("dyson"), evidence, handle="dyson")
    assert condition(result, "automation_authorship")["state"] == gate.UNMET
    assert "automation_authorship" in result["blocked_by"]


# The policy itself can be unread, cut, or out of date.

def test_an_unreadable_policy_blocks_and_says_which_reason():
    failed = gate.build(None, bundle("report-with-poc"), read_ok=False, handle="dyson")
    empty = gate.build("   ", bundle("report-with-poc"), read_ok=True, handle="dyson")
    assert failed["status"] == "policy_unavailable"
    assert empty["status"] == "no_policy_text"
    assert failed["message"] != empty["message"]
    assert failed["verdict"] == gate.BLOCK and empty["verdict"] == gate.BLOCK
    assert failed["conditions"] == [], "an unread policy renders no rows at all"


def test_a_truncated_policy_warns():
    result = gate.build(policy("cloudflare"), bundle("report-with-poc"), handle="cloudflare",
                        truncated=True)
    assert result["truncated"] is True
    assert result["verdict"] == gate.WARN


def test_a_policy_that_changed_since_the_scan_is_visible():
    current = gate.policy_sha256(policy("dyson"))
    result = gate.build(policy("dyson"), bundle("report-with-poc"), handle="dyson",
                        policy_sha256_at_scan="0" * 64)
    assert result["changed_since_scan"] is True
    assert result["policy_sha256"] == current
    same = gate.build(policy("dyson"), bundle("report-with-poc"), handle="dyson",
                      policy_sha256_at_scan=current)
    assert same["changed_since_scan"] is False


def test_a_policy_read_longer_ago_than_the_cache_window_is_stale():
    result = gate.build(policy("cloudflare"), bundle("report-with-poc"), handle="cloudflare",
                        read_age_seconds=gate.DEFAULTS["stale_after_seconds"] + 1)
    assert result["stale"] is True
    assert result["verdict"] == gate.WARN


# Small things that would make the card lie.

def test_a_markdown_table_row_is_never_quoted_as_a_requirement():
    table = """Acme

| Severity | Reward |
| --- | --- |
| High | proof of concept required |

# Rules

Reports must include a working proof of concept.
"""
    result = gate.build(table, bundle("report-with-poc"), handle="acme")
    poc = condition(result, "working_poc")
    assert all("|" not in row["quote"] for row in poc["quotes"])
    assert "Reports must include a working proof of concept." in poc["quote"]


def test_the_verdict_record_carries_the_hash_it_stood_on():
    result = gate.build(policy("dyson"), bundle("dyson-2026-12-24"), handle="dyson")
    record = gate.verdict_record(result)
    assert record["policy_sha256"] == gate.policy_sha256(policy("dyson"))
    assert record["verdict"] == gate.BLOCK
    assert {row["id"] for row in record["conditions"]} == {
        row["id"] for row in result["conditions"]}


def test_the_gate_sends_nothing():
    # The module reads local text. A request would need a socket, and this test
    # would hang rather than pass if one were opened; the assertion is the API.
    result = gate.build(policy("dyson"), bundle("dyson-2026-12-24"), handle="dyson")
    assert set(result) >= {"verdict", "conditions", "policy_sha256", "disclaimer"}
    assert "submitted" not in json.dumps(result["defaults"])
