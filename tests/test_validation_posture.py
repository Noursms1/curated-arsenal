# -*- coding: utf-8 -*-
"""Not read is not permitted, and the gate says which it was.

A program whose posture on automated testing was never read is a program whose
permission nobody has. The badge already refuses to read a rate field as a
permission; the gate has to hold the same line, or a re-issue goes out on the
operator's authority with no policy behind it and the record does not say so. The
operator can still say yes explicitly, and then the summary records an override
rather than a policy.
"""
from __future__ import annotations

from engine import findings, validation

READ_AND_ALLOWED = "Automated scanning of the in-scope assets is permitted."


def _finding():
    return findings.make_finding(
        title="Reflected script in q", target="https://in-scope.test/search?q=1",
        severity="high", kind="xss_reflected", detail="<script>alert(1)</script>",
        tool={"id": "xss_reflected", "version": "1"},
        evidence_items=[findings.evidence(
            "request", "the payload request",
            "GET /search?q=1 HTTP/1.1\nHost: in-scope.test\n")])


def _sender(answer):
    calls = []

    def send(request):
        calls.append(request)
        return answer

    send.calls = calls
    return send


ANSWER = {"status_code": 200, "text": "<script>alert(1)</script>",
          "excerpt": "HTTP/1.1 200 OK"}


def test_an_unread_posture_sends_nothing_and_every_finding_says_so():
    send = _sender(ANSWER)
    result, summary = validation.validate_findings([_finding()], send=send, rate_seconds=0)
    only = result[0]
    assert send.calls == [], "a program nobody read is not a program to send to"
    assert summary["requests_used"] == 0
    assert summary["posture_unstated"] is True
    assert summary["posture_override"] is False
    assert only["validation"]["state"] == "could_not_validate"
    assert only["validation"]["reason"] == validation.POSTURE_UNKNOWN
    assert only["submittable"] is False
    assert "posture on automated testing was never read" in validation.summary_line(summary)


def test_an_explicit_override_sends_and_is_recorded_as_an_override():
    send = _sender(ANSWER)
    result, summary = validation.validate_findings(
        [_finding()], send=send, rate_seconds=0, allow_unstated=True)
    assert len(send.calls) == 1
    assert summary["posture_override"] is True
    assert summary["posture_unstated"] is False
    assert result[0]["validation"]["state"] == "validated"


def test_a_policy_that_was_read_and_permits_needs_no_override():
    send = _sender(ANSWER)
    result, summary = validation.validate_findings(
        [_finding()], send=send, rate_seconds=0, policy=READ_AND_ALLOWED)
    assert len(send.calls) == 1
    assert summary["posture_override"] is False
    assert summary["policy_status"] == "allowed"
    assert result[0]["validation"]["state"] == "validated"


def test_a_policy_that_was_read_and_forbids_is_still_a_refusal():
    send = _sender(ANSWER)
    result, summary = validation.validate_findings(
        [_finding()], send=send, rate_seconds=0,
        policy="Do not use automated tools or scanners. Reports produced that way "
               "will be closed.",
        allow_unstated=True)
    assert send.calls == []
    assert summary["program_prohibits"] is True
    assert result[0]["validation"]["reason"] == validation.PROGRAM_PROHIBITS
