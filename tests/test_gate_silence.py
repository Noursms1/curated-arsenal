# -*- coding: utf-8 -*-
"""Silence is not permission: the four cases, the one guard, and what the record keeps.

Nour's standard, 22:53: the gate that mapped `not_stated` and the ambiguous text to
`allowed` must stop doing it, the guard that refuses to call silence permission must
be the one on the run path rather than a second copy, and the run must record what
the gate read and what it decided. These tests are that claim made executable.
"""
from __future__ import annotations

import hashlib
import json
import os

import pytest

from engine import hackerone_api, program_matrix, program_profiles, program_rules
from engine.hackerone_api import ProgramScope
from engine.scope import Asset

H1 = {"X-HackerOne-Username": "nour-h1", "X-HackerOne-Token": "h1-secret-token-value"}

PROFILES = json.load(
    open(os.path.join(program_profiles.BASE_DIR, "config", "program_profiles.json"),
         encoding="utf-8"))["programs"]


def _snapshot(handle):
    return program_profiles.read_snapshot(PROFILES[handle])


def _gate(handle):
    return program_rules.check(_snapshot(handle), None, program_rules.CLASS_AUTOMATED,
                               profile=PROFILES[handle], handle=handle)


# --------------------------------------------------------------- the four cases
# The table the evidence pack reported, as an assertion. Every program that has a
# profile, and the answer the gate gives it.
TABLE = (
    # explicit permission, and a policy that names automation and forbids nothing
    ("amazonvrp", "allowed"),
    ("cloudflare", "allowed"),
    # needs_validation: the policy closes unvalidated findings, not the run
    ("spacexsi", "allowed"),
    # explicit prohibition
    ("slack", "blocked"),
    ("vimeo", "blocked"),
    ("basecamp", "blocked"),
    # records `allowed`, but the sentence sits under a heading that forbids it
    ("twilio", "blocked"),
    # not_stated: the policy was read and says nothing about automation
    ("coinbase", "unknown"),
    # ambiguous: the recorded permission stands on a header instruction, and the
    # keyword reader separately matches a sentence about third parties, so the
    # gate refuses it as a prohibition rather than as silence. Refused either way.
    ("robinhood", "blocked"),
    ("wolt", "unknown"),
    # does not prohibit, does not permit: a decision, not an assumption
    ("grab", "unstated"),
)


@pytest.mark.parametrize("handle,expected", TABLE)
def test_the_gate_answers_every_profile_that_has_one(handle, expected):
    result = _gate(handle)
    assert result["status"] == expected, (handle, result)


@pytest.mark.parametrize("handle", ("coinbase", "robinhood", "wolt"))
def test_a_program_whose_policy_says_nothing_is_never_allowed(handle):
    """The defect, in three live cases: silence and ambiguity resolved to a run."""
    result = _gate(handle)
    assert result["status"] != "allowed", (handle, result)
    assert result["status"] in ("unknown", "unstated", "blocked"), (handle, result)
    assert result["decided_by"] == "rules", (handle, result)
    assert result["profile_silent"] is True, (handle, result)
    reading = result["automation_reading"]
    assert reading["value"] in ("unstated", "manual"), (handle, reading)
    # Either the refusal says in words that silence is not permission, or the
    # reading says the matched clause is not about automation at all.
    assert ("Silence is not permission" in (result["message"] or "")
            or reading["value"] == "manual"), (handle, result)


def test_the_word_traffic_is_not_the_word_automation():
    """A policy about traffic is not a policy about scanners.

    Coinbase is the live case: the snapshot talks about traffic and requests, and
    never about automated tools. Counting those words as an answer is how silence
    became a permission, so the mention test asks for the word itself.
    """
    result = program_rules.check("Please keep your traffic reasonable.", None,
                                 program_rules.CLASS_AUTOMATED)
    assert result["status"] == "unknown", result
    assert result["reason"] == "policy_unstated", result
    assert result["automation_reading"]["policy_mentions_automation"] is False, result


def test_a_policy_that_names_automation_and_forbids_nothing_is_allowed():
    result = program_rules.check(
        "Automated scanning is welcome. Stay under 5 requests per second.", None,
        program_rules.CLASS_AUTOMATED)
    assert result["status"] == "allowed", result
    assert result["automation_reading"]["value"] == "allowed", result


def test_a_sentence_that_restricts_something_else_is_not_a_verdict_about_automation():
    """A prohibition that never mentions automation is a question, not a ban.

    It is also not a permission: the reading says so, and the gate refuses rather
    than treating a ban on something else as a yes for scanners.
    """
    reading = program_matrix.automation_reading(
        "Do not test the payment provider.",
        {"status": "blocked", "matches": [{"sentence": "Do not test the payment provider."}]})
    assert reading["value"] == "manual", reading
    assert reading["reason"] == "a clause restricts something without addressing automation"


# --------------------------------------------------- one guard, not a second copy
def test_the_run_path_calls_the_matrix_guard_rather_than_copying_it(monkeypatch):
    """The requirement in his words: the guard at program_matrix is on the run path."""
    calls = []

    def spy(policy, verdict, handle=None):
        calls.append((policy, (verdict or {}).get("status"), handle))
        return {"value": "unstated", "quote": None, "reader": "spy",
                "reason": "the spy answered", "keyword_status": (verdict or {}).get("status"),
                "policy_mentions_automation": False, "handle": handle}

    monkeypatch.setattr(program_matrix, "automation_reading", spy)
    result = program_rules.check("A policy with no automation in it at all.", None,
                                 program_rules.CLASS_AUTOMATED, handle="a-program")
    assert calls, "program_rules did not call program_matrix.automation_reading"
    assert result["automation_reading"]["reader"] == "spy", result
    assert result["status"] == "unknown", result


def test_the_reading_names_its_reader_so_a_verdict_can_be_audited():
    result = _gate("coinbase")
    assert result["automation_reading"]["reader"] == program_matrix.READER_VERSION
    assert program_matrix.READER_VERSION.startswith("program_matrix.automation_reading/")


def test_a_prohibition_the_reader_found_still_stands(monkeypatch):
    """The guard must not soften a refusal: silence is refused, a ban is a ban."""
    result = program_rules.check(
        "Do not use automated tools or scanners.", None, program_rules.CLASS_AUTOMATED)
    assert result["status"] == "blocked", result


# ------------------------------------------------- what the profile states mean
def test_a_header_instruction_is_not_a_permission_to_run_a_scanner():
    for handle in ("robinhood", "wolt"):
        entry = PROFILES[handle]["automation"]
        assert program_profiles.permission_attaches_to_automation(entry["quote"]) is None
        assert program_profiles.automation_state(PROFILES[handle]) == program_profiles.AUTOMATION_NOT_STATED
        assert program_profiles.automation_verdict(PROFILES[handle]) is None


def test_a_snapshot_that_does_not_prohibit_is_not_a_permission_either():
    verdict = program_profiles.automation_verdict(PROFILES["grab"])
    assert verdict["state"] == program_profiles.AUTOMATION_NOT_PROHIBITED
    assert verdict["status"] == "unstated", verdict
    assert "does not permit it either" in verdict["message"]


def test_a_stated_requirement_still_allows_the_run_it_describes():
    """spacexsi is not silence: the policy names automation and closes unvalidated output."""
    verdict = program_profiles.automation_verdict(PROFILES["spacexsi"])
    assert verdict["state"] == program_profiles.AUTOMATION_NEEDS_VALIDATION
    assert verdict["status"] == "allowed", verdict
    assert verdict["needs_validation"] is True
    assert verdict["quote"]


# ------------------------------------------------- what the record keeps
def _scope(policy, handle="unprofiled"):
    return ProgramScope(
        program=handle,
        assets=[Asset("wildcard", "vimeo.com")],
        out_of_scope=[],
        fetched_at="2026-12-16T00:00:00.000Z",
        details={
            "*.vimeo.com": {
                "identifier": "*.vimeo.com",
                "type": "WILDCARD",
                "eligible_for_bounty": True,
                "eligible_for_submission": True,
                "max_severity": "critical",
            }
        },
        policy=policy,
    )


def test_the_record_of_a_run_carries_the_policy_it_read():
    from app import _program_policy

    policy = "Automated scanning is welcome. Stay under 5 requests per second."
    gate = _program_policy(_scope(policy), handle="unprofiled")
    assert gate["status"] == "allowed", gate
    read = gate["read"]
    assert read["policy_sha256"] == hashlib.sha256(policy.encode("utf-8")).hexdigest()
    assert read["policy_chars"] == len(policy)
    assert read["reader"] == program_matrix.READER_VERSION
    assert read["read_at"].endswith("Z") and "T" in read["read_at"]
    assert gate["automation_reading"]["value"] == "allowed", gate


def test_the_record_of_a_silent_policy_says_what_was_read_and_why_it_refused():
    from app import _program_policy

    policy = "Please keep your traffic reasonable."
    gate = _program_policy(_scope(policy), handle="unprofiled")
    assert gate["status"] == "unknown", gate
    assert gate["reason"] if "reason" in gate else True
    assert gate["automation_reading"]["value"] == "unstated", gate
    assert gate["read"]["policy_sha256"] == hashlib.sha256(policy.encode("utf-8")).hexdigest()
    assert "Silence is not permission" in gate["message"], gate


# ---------------------------------------------------------------- the run path
def _patch_scope(monkeypatch, scope):
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", lambda p, u, t, **k: scope)


def _patch_detail(monkeypatch, policy):
    """The card and the panel read the program detail, so the policy has to be there."""
    monkeypatch.setattr(
        hackerone_api, "fetch_program_detail", lambda h, u, t, **k: {
            "handle": "unprofiled", "assets": [], "exclusions": [], "policy": policy,
            "policy_truncated": False, "details_available": True, "details_error": None,
            "details_status": 200, "details_source": "program", "details_response_keys": [],
            "rules": program_rules.check(policy, [], program_rules.CLASS_AUTOMATED,
                                         handle="unprofiled"),
        })


def _ok_run(*a, **k):
    return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}


def test_a_run_on_a_silent_policy_is_refused_and_the_refusal_names_the_reading(
        client, auth, monkeypatch, declare_the_catalogue):
    declare_the_catalogue()
    from app import runner

    _patch_scope(monkeypatch, _scope("Please keep your traffic reasonable."))
    _patch_detail(monkeypatch, "Please keep your traffic reasonable.")
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    run = client.post(
        "/api/run_tool/crtsh",
        json={"program": "unprofiled", "scope_mode": "program", "args": ["www.vimeo.com"]},
        headers=dict(auth, **H1),
    )
    assert run.status_code == 403, run.get_data(as_text=True)
    detail = run.get_json()["error"]["detail"]
    assert detail["reason"] == "program_rules_unavailable", detail
    assert "Silence is not permission" in run.get_json()["error"]["message"]


def test_an_allowed_run_returns_the_read_and_the_verdict_beside_its_result(
        client, auth, monkeypatch, declare_the_catalogue):
    declare_the_catalogue()
    from app import runner

    policy = "Automated scanning is welcome. Stay under 5 requests per second."
    _patch_scope(monkeypatch, _scope(policy))
    _patch_detail(monkeypatch, policy)
    monkeypatch.setattr(runner, "run_tool", _ok_run)
    run = client.post(
        "/api/run_tool/crtsh",
        json={"program": "unprofiled", "scope_mode": "program", "args": ["www.vimeo.com"]},
        headers=dict(auth, **H1),
    )
    assert run.status_code == 200, run.get_data(as_text=True)
    body = run.get_json()
    shown = body.get("program_policy") or (body.get("result") or {}).get("program_policy")
    assert shown, body.keys()
    assert shown["status"] == "allowed", shown
    assert shown["read"]["policy_sha256"] == hashlib.sha256(policy.encode("utf-8")).hexdigest()
    assert shown["read"]["reader"] == program_matrix.READER_VERSION
    assert shown["automation_reading"]["value"] == "allowed", shown
