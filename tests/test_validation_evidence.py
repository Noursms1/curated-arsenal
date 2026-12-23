# -*- coding: utf-8 -*-
"""`not_validated` is reserved for a comparison the gate actually performed.

A finding whose record states its condition as a sentence, and names no value that
was sent, cannot be confirmed or denied by re-issuing the request: matching the
sentence against the answer proves nothing either way. The gate said `not_validated`
there, which reads as "the condition is gone" - and on the two withdrawn SQLi
findings it said exactly that about a class whose proof is a comparison against a
baseline. This is the general rule: a payload it cannot find, a response it cannot
read, a differential it cannot reproduce - all `could_not_validate`, with the reason.
"""
from __future__ import annotations

from engine import findings, validation

# A program whose policy was read and permits automated testing. The posture rule
# is a later change; these tests are about what the gate compares.
ALLOWED = "Automated scanning of the in-scope assets is permitted."


def _finding(kind, detail, checked, request="GET /?q=arsenal' HTTP/1.1\nHost: in-scope.test"):
    return findings.make_finding(
        title=detail,
        target="https://in-scope.test/?q=arsenal'",
        severity="high",
        kind=kind,
        detail=detail,
        checked=checked,
        tool={"id": "sql_injection_error_based_time_based_boo", "version": "1"},
        evidence_items=[findings.evidence("request", "the payload request", request)],
    )


def _sender(answer):
    calls = []

    def send(request):
        calls.append(request)
        return answer

    send.calls = calls
    return send


ANSWER = {"status_code": 200, "text": "HTTP/1.1 200 OK\n\n<html>nothing here</html>",
          "excerpt": "HTTP/1.1 200 OK\n\n<html>nothing here</html>"}


def test_a_condition_stated_as_a_description_is_not_compared_and_costs_no_request():
    finding = _finding("sql_injection", "boolean-based: parameter q",
                       "sent ' in parameter q and compared the response with the baseline")
    send = _sender(ANSWER)
    result, summary = validation.validate_findings(
        [finding], send=send, rate_seconds=0, policy=ALLOWED)
    only = result[0]
    assert only["validation"]["state"] == "could_not_validate"
    assert only["validation"]["reason"] == validation.NO_COMPARABLE_EVIDENCE
    assert only["submittable"] is False
    assert "Not submittable" in only["report_block"]
    assert send.calls == [], "no request is spent on a comparison that cannot happen"
    assert summary["requests_used"] == 0


def test_a_one_token_marker_with_no_payload_is_still_compared():
    """A version string is a value an answer carries; it is not a description."""
    finding = findings.make_finding(
        title="Server version disclosed", target="https://in-scope.test/",
        severity="low", kind="technology_version_finding", detail="nginx/1.18.0",
        tool={"id": "server_version", "version": "1"},
        evidence_items=[
            findings.evidence("request", "GET /",
                              "GET / HTTP/1.1\nHost: in-scope.test"),
            findings.evidence("output", "header", "server: nginx/1.18.0")])
    send = _sender({"status_code": 200, "text": "server: nginx/1.18.0",
                    "excerpt": "server: nginx/1.18.0"})
    result, _ = validation.validate_findings(
        [finding], send=send, rate_seconds=0, policy=ALLOWED)
    assert result[0]["validation"]["state"] == "validated"
    assert validation.is_description("nginx/1.18.0") is False
    assert validation.is_description("boolean-based: parameter q") is True
