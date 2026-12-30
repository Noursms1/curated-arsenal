# -*- coding: utf-8 -*-
"""The submission path: a report leaves on the person's word for that report, and not before.

Two gates are held here, and they are separate claims:

  * the finding's verdict is one of the three words, with its evidence, its asset and its
    reason - a report whose findings carry no verdict is refused before the policy
    question is even asked;
  * the report carries an approval bound to the hash of the body that would be sent, so an
    approval given for an earlier draft, or for another report to the same program, does
    not carry. A policy that permits the step is not the person having read this text.
"""
from __future__ import annotations

import json

import pytest

from engine import hackerone_submit as submit


def _finding(**over):
    finding = {
        "record_type": "vulnerability",
        "verdict": "confirmed",
        "asset": "https://www.tumblr.com/",
        "reason": "the header is absent and the control shows it present elsewhere",
        "evidence": [{"label": "validation response", "excerpt": "HTTP/1.1 200 OK"}],
        # Where it failed: nothing did, for a confirmed finding.
        "place": "none",
    }
    finding.update(over)
    return finding


def _report(**over):
    report = {
        "program": "automattic",
        "asset": "https://www.tumblr.com/",
        "title": "Permissions-Policy is not set",
        "severity": "low",
        "weakness": "Missing Encryption of Sensitive Data",
        "weakness_id": "34",
        "summary": "The response carries no Permissions-Policy header.",
        "steps": ["GET https://www.tumblr.com/", "Read the response headers."],
        "evidence": [{"label": "validation response", "excerpt": "HTTP/1.1 200 OK"}],
        "impact": "The browser is free to use features the site did not intend to allow.",
        "validation": {"state": "validated",
                       "request": {"method": "GET", "url": "https://www.tumblr.com/"},
                       "status_code": 200, "detail": "The condition is still absent."},
        "findings": [_finding()],
    }
    report.update(over)
    return report


# ------------------------------------------------------------- the approval


def test_a_report_with_no_approval_is_refused_and_nothing_is_sent(monkeypatch):
    def explode(*args, **kwargs):  # pragma: no cover - it must never be reached
        raise AssertionError("a report with no approval was sent")

    monkeypatch.setattr("requests.post", explode)
    result = submit.send(_report(), username="nsmso", token="t")
    assert result["sent"] is False
    assert result["refused"] is True
    assert "No approval is recorded for this report" in result["reason"]


def test_the_approval_is_bound_to_the_body_that_would_be_sent():
    report = _report()
    approved = submit.approval_for(report, approved_by="Nour", at="2026-12-30T08:00:00Z")
    assert approved["approval"]["body_sha256"] == submit.body_sha256(report)
    assert approved["approval"]["approved_by"] == "Nour"


def test_an_approval_given_for_an_earlier_draft_does_not_carry():
    report = _report()
    approved = submit.approval_for(report, approved_by="Nour", at="2026-12-30T08:00:00Z")
    edited = dict(approved)
    edited["summary"] = "A different sentence than the one the person read."
    refusal = submit.submission_refusal(edited)
    assert refusal is not None
    assert "different body" in refusal["reason"]
    assert refusal["body_changed"]["approved"] != refusal["body_changed"]["current"]


def test_an_approval_that_does_not_say_who_gave_it_is_refused():
    report = _report()
    report["approval"] = {"approved_by": "  ", "at": "2026-12-30T08:00:00Z",
                          "body_sha256": submit.body_sha256(report)}
    refusal = submit.submission_refusal(report)
    assert refusal is not None
    assert refusal["approval_missing"] == ["approved_by"]


def test_an_approval_cannot_be_minted_without_a_name():
    with pytest.raises(submit.SubmitError):
        submit.approval_for(_report(), approved_by="   ")


def test_the_approved_report_is_the_report_that_sends(monkeypatch):
    calls = []

    class Response:
        status_code = 201
        text = json.dumps({"data": {"id": "42", "type": "report"}})

        def json(self):
            return json.loads(self.text)

    def fake_post(url, **kwargs):
        calls.append(kwargs)
        return Response()

    monkeypatch.setattr("requests.post", fake_post)
    approved = submit.approval_for(_report(), approved_by="Nour", at="2026-12-30T08:00:00Z")
    result = submit.send(approved, username="nsmso", token="t")
    assert result["sent"] is True
    assert len(calls) == 1
    assert "approval" not in json.dumps(calls[0]["json"]), "the approval is not part of the body"


# --------------------------------------------------------------- the verdict


def test_a_finding_with_a_fourth_verdict_word_refuses_the_report():
    report = _report(findings=[_finding(verdict="likely")])
    refusal = submit.submission_refusal(report)
    assert refusal is not None
    assert refusal["verdict_problems"]
    assert "confirmed, not_confirmed or cannot_determine" in refusal["reason"]


def test_a_finding_with_no_asset_refuses_the_report():
    report = _report(findings=[_finding(asset="")])
    refusal = submit.submission_refusal(report)
    assert refusal is not None
    assert any("does not name the asset" in problem for problem in refusal["verdict_problems"])


def test_a_report_whose_findings_all_carry_verdicts_and_an_approval_has_no_refusal():
    report = submit.approval_for(_report(), approved_by="Nour", at="2026-12-30T08:00:00Z")
    assert submit.submission_refusal(report) is None


def test_a_report_with_no_findings_is_not_refused_by_the_verdict_gate():
    """The verdict gate is about the findings a report carries, not about requiring some."""
    report = submit.approval_for(_report(findings=[]), approved_by="Nour",
                                 at="2026-12-30T08:00:00Z")
    assert submit.submission_refusal(report) is None
