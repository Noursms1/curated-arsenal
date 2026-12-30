# -*- coding: utf-8 -*-
"""The send path asks the same question as the routes: forbidden, silence, another program.

Three defects, from the reconciliation: the send refused only on `forbidden`, so an
unreadable policy went out while the step routes would have required a person; a policy
cut at the reader's cap read as a complete one with fewer conditions; and a report for one
program could be cleared or refused against another's policy by a caller that skipped the
layer below. Each test is one of those claims.
"""
from __future__ import annotations

import pytest

from engine import hackerone_submit, step_log, step_policy


def _ready_report(reading):
    """A report with every field `problems()` asks for, so the refusal is the reading's."""
    return {
        "program": "acme",
        "submission_step": reading,
        "asset": "https://www.acme.test/",
        "title": "A finding",
        "severity": "low",
        "weakness_id": "34",
        "summary": "What was found.",
        "steps": ["GET https://www.acme.test/"],
        "evidence": [{"label": "response", "excerpt": "HTTP/1.1 200 OK"}],
        "validation": {"state": "validated"},
    }


POLICY = """# Submission

A working proof of concept is required for every report.
"""


def _read(text=POLICY, truncated=False):
    from engine import policy_read

    return policy_read.PolicyRead(program="acme", text=text, truncated=truncated)


def _reading(text=POLICY, report=None, truncated=False, program="acme"):
    reader = policy_read_with(text, truncated=truncated, program=program)
    step = step_policy.step(kind=step_policy.STEP_SUBMIT_REPORT, id="submit_report:acme",
                            target=None, program=program, report=report or {})
    return reader.step(step)


def policy_read_with(text, *, truncated=False, program="acme"):
    from engine import policy_read

    return policy_read.PolicyRead(program=program, text=text, truncated=truncated)


# ------------------------------------------------------------- the class of defect
def test_an_unmet_condition_is_refused_with_its_sentence():
    reading = _reading(report={"poc": False})
    assert reading["verdict"] == "forbidden", reading
    refusal = hackerone_submit.submission_refusal({"program": "acme", "submission_step": reading})
    assert refusal and refusal["allowed"] is False, refusal
    assert refusal["quote"], refusal
    assert refusal["blocked"] == ["proof_of_concept"], refusal


def test_a_report_that_meets_the_conditions_is_not_refused_on_the_reading():
    reading = _reading(report={"poc": True})
    assert reading["verdict"] == "permitted", reading
    # The reading does not refuse it; the person's approval on this report is the other
    # question, and it is answered here so this test is about the reading.
    approved = hackerone_submit.approval_for(
        {"program": "acme", "submission_step": reading}, approved_by="nour",
        at="2026-12-30T08:00:00Z")
    assert hackerone_submit.submission_refusal(approved) is None


# ------------------------------------------------------------------ 1. silence
SILENT = "Please keep your traffic reasonable.\n"


def test_silence_with_no_approval_is_refused_at_the_send():
    """The defect: not_stated passed the send while the routes would have asked a person."""
    reading = _reading(SILENT, report={"poc": True})
    assert reading["verdict"] == "not_stated", reading
    refusal = hackerone_submit.submission_refusal({"program": "acme", "submission_step": reading})
    assert refusal and refusal["allowed"] is False, refusal
    assert refusal["needs_decision"] is True, refusal
    assert "not state" in refusal["reason"], refusal


def test_silence_the_person_approved_is_not_refused_at_the_send(monkeypatch):
    """One rule, both paths: the approval the routes look up is the one the send looks up."""
    reading = _reading(SILENT, report={"poc": True})
    approved = step_policy.approve(reading, approver="nour", note="proceed, low risk")
    stored = approved["decision"]

    monkeypatch.setattr(step_log, "find_approval",
                        lambda program, step, version, store=None, **_: stored)
    report = hackerone_submit.approval_for(
        {"program": "acme", "submission_step": reading}, approved_by="nour",
        at="2026-12-30T08:00:00Z")
    assert hackerone_submit.submission_refusal(report) is None


def test_an_approval_for_another_step_does_not_travel_to_the_send(monkeypatch):
    reading = _reading(SILENT, report={"poc": True})
    approved = step_policy.approve(reading, approver="nour")
    elsewhere = dict(approved["decision"], step={"kind": "tool_run", "id": "tool_run:crtsh",
                                                 "target": "www.acme.test"})
    monkeypatch.setattr(step_log, "find_approval",
                        lambda program, step, version, store=None, **_: elsewhere)
    refusal = hackerone_submit.submission_refusal({"program": "acme", "submission_step": reading})
    assert refusal and refusal["allowed"] is False, refusal


# --------------------------------------------------------------- 2. truncation
def test_a_truncated_policy_is_silence_rather_than_a_complete_one():
    reading = _reading(POLICY, report={"poc": True}, truncated=True)
    assert reading["verdict"] == "not_stated", reading
    assert reading["reason_code"] == "policy_truncated", reading
    assert "cut at the reader's character cap" in reading["reason"], reading


def test_a_truncated_policy_still_refuses_an_requirement_it_did_read():
    """What was read still counts: a cut policy is not a licence to ignore its own words."""
    reading = _reading(POLICY, report={"poc": False}, truncated=True)
    assert reading["verdict"] == "forbidden", reading
    assert reading["quote"], reading


# ------------------------------------------------------------------- 3. the handle
def test_a_report_for_one_program_is_not_answered_by_another_programs_policy():
    reading = _reading(report={"poc": True})
    refusal = hackerone_submit.submission_refusal(
        {"program": "other", "submission_step": reading})
    assert refusal and refusal["allowed"] is False, refusal
    assert refusal["handle_mismatch"] == {"report": "other", "policy": "acme"}, refusal
    assert "another's report" in refusal["reason"], refusal


def test_the_send_refuses_and_says_why_without_calling_the_network(monkeypatch):
    """`send` must not reach the network when the reading refuses it."""
    reading = _reading(SILENT, report={"poc": True})
    called = []
    monkeypatch.setattr("requests.post", lambda *a, **k: called.append(1))
    # Ready and approved, so the only thing left that can refuse it is the reading.
    report = hackerone_submit.approval_for(_ready_report(reading), approved_by="nour",
                                          at="2026-12-30T08:00:00Z")
    result = hackerone_submit.send(report, username="u", token="t")
    assert result["sent"] is False and result.get("refused") is True, result
    assert called == [], called


# ------------------------------------------- 4. a condition the report cannot answer
# The decision: ask once, before any send, and no answer means no send. A condition the
# policy states and the evidence cannot answer waits indefinitely: it does not clear, it
# does not refuse, and it does not expire into either.
UNANSWERABLE = """# Submission

Low-impact findings are accepted unless you have a working proof of concept.
"""


def test_a_report_with_an_unanswered_condition_cannot_be_sent():
    reading = _reading(UNANSWERABLE, report={"poc": True})
    assert reading["verdict"] == step_policy.VERDICT_UNSETTLED, reading
    assert reading["reason_code"] == "condition_not_checkable", reading
    assert reading["quote"], reading
    refusal = hackerone_submit.submission_refusal({"program": "acme", "submission_step": reading})
    assert refusal and refusal["allowed"] is False, refusal
    assert refusal["verdict"] == step_policy.VERDICT_UNSETTLED, refusal
    assert refusal["needs_decision"] is True, refusal
    assert refusal["waits_for_answer"] is True, refusal
    # No timeout, no default: an unanswered condition does not become a send with time.
    assert refusal["expires_at"] is None, refusal


def test_an_unsettled_report_is_not_a_refusal_and_not_a_pass():
    reading = _reading(UNANSWERABLE, report={"poc": True})
    run = step_policy.may_run(reading)
    assert run["run"] is False
    assert run["needs_approval"] is True
    assert reading["verdict"] != step_policy.VERDICT_FORBIDDEN
    assert reading["verdict"] != step_policy.VERDICT_PERMITTED


def test_the_answer_the_person_gives_is_what_lets_it_send(monkeypatch):
    reading = _reading(UNANSWERABLE, report={"poc": True})
    approved = step_policy.approve(reading, approver="nour",
                                   note="the finding has a PoC in the attachment")
    assert step_policy.may_run(approved)["run"] is True
    monkeypatch.setattr(step_log, "find_approval",
                        lambda program, step, version, store=None, **_: approved["decision"])
    report = hackerone_submit.approval_for(
        {"program": "acme", "submission_step": reading}, approved_by="nour",
        at="2026-12-30T08:00:00Z")
    assert hackerone_submit.submission_refusal(report) is None
