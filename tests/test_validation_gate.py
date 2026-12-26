"""The validation gate runs inside every run, and its numbers are honest."""

from __future__ import annotations

from engine import findings, validation


ALLOWED_POLICY = "Automated scanning of the in-scope assets is permitted."


def _finding(title, kind, detail, target="https://in-scope.test/search?q=1",
             request="GET /search?q=1 HTTP/1.1\nHost: in-scope.test\n"):
    return findings.make_finding(
        title=title, target=target, severity="high", kind=kind, detail=detail,
        tool={"id": "xss_reflected", "version": "1"},
        evidence_items=[findings.evidence("request", "the payload request", request)],
    )


def _sender(answer):
    calls = []

    def send(request):
        calls.append(request)
        return answer

    send.calls = calls
    return send


ANSWER_STILL_THERE = {
    "status_code": 200,
    "text": "HTTP/1.1 200 OK\n\n<script>alert(1)</script>",
    "excerpt": "HTTP/1.1 200 OK\n\n<script>alert(1)</script>",
}


ANSWER_GONE = {
    "status_code": 200,
    "text": "HTTP/1.1 200 OK\n\n<p>nothing here</p>",
    "excerpt": "HTTP/1.1 200 OK\n\n<p>nothing here</p>",
}


def test_the_summary_counts_entered_validated_and_could_not():
    findings_in = [
        _finding("Still reflected", "xss_reflected", "<script>alert(1)</script>"),
        _finding("Now gone", "xss_reflected", "<script>alert(2)</script>"),
        _finding("SQLi description", "sql_injection",
                 "boolean-based: parameter q",
                 request="GET /?q=arsenal' HTTP/1.1\nHost: in-scope.test"),
    ]
    send = _sender(ANSWER_STILL_THERE)
    results, summary = validation.validate_findings(
        findings_in, send=send, rate_seconds=0, policy=ALLOWED_POLICY)

    assert summary["total"] == 3
    assert summary["validated"] == 1
    assert summary["not_validated"] == 1
    assert summary["could_not_validate"] == 1
    assert summary["requests_used"] == 2
    by_state = {r["validation"]["state"]: r for r in results}
    assert by_state["could_not_validate"]["validation"]["reason"] == validation.NO_COMPARABLE_EVIDENCE
    assert by_state["could_not_validate"]["submittable"] is False


def test_the_three_withdrawn_findings_go_through_the_gate_and_get_states():
    withdrawn = [
        _finding("SQLi candidate", "sql_injection",
                 "boolean-based: parameter q",
                 request="GET /?q=arsenal' HTTP/1.1\nHost: in-scope.test"),
        _finding("Open redirect candidate", "open_redirect_bypass",
                 "//example.org/",
                 target="https://help.example/?return_to=%2F%2Fexample.org%2F",
                 request="GET /?return_to=%2F%2Fexample.org%2F HTTP/1.1\nHost: help.example\n"),
        _finding("Reflected XSS candidate", "xss_reflected",
                 "<script>alert(1)</script>"),
    ]

    def send(request):
        url = request["url"]
        if "q=arsenal" in url:
            return ANSWER_GONE
        if "return_to" in url:
            return {
                "status_code": 302,
                "text": "HTTP/1.1 302 Found\nLocation: https://help.example/en/?return_to=//example.org/",
                "excerpt": "HTTP/1.1 302 Found",
            }
        return ANSWER_STILL_THERE

    results, summary = validation.validate_findings(
        withdrawn, send=send, rate_seconds=0, policy=ALLOWED_POLICY)

    assert summary["total"] == 3
    assert summary["validated"] == 1
    assert summary["not_validated"] == 1
    assert summary["could_not_validate"] == 1

    states = [r["validation"]["state"] for r in results]
    reasons = [r["validation"]["reason"] for r in results]
    assert validation.VALIDATED in states
    assert validation.NOT_VALIDATED in states
    assert validation.NO_COMPARABLE_EVIDENCE in reasons
    assert all(r["submittable"] is False for r in results
               if r["validation"]["state"] != validation.VALIDATED)


def test_only_validated_findings_are_submittable():
    findings_in = [
        _finding("Good", "xss_reflected", "<script>alert(1)</script>"),
        _finding("Bad", "xss_reflected", "<script>alert(2)</script>"),
    ]
    send = _sender(ANSWER_STILL_THERE)
    results, _ = validation.validate_findings(
        findings_in, send=send, rate_seconds=0, policy=ALLOWED_POLICY)
    by_title = {r["title"]: r for r in results}
    assert by_title["Good"]["submittable"] is True
    assert by_title["Bad"]["submittable"] is False
    assert "**Not submittable" in by_title["Bad"]["report_block"]
    assert "- Validation: validated" in by_title["Good"]["report_block"]
    assert "- Validation: not validated" in by_title["Bad"]["report_block"]
