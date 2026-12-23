# -*- coding: utf-8 -*-
"""A redirect finding is confirmed by the host in the Location, not by a substring.

The tool was fooled once: a locale redirect that carries the parameter along
(`/?return_to=//example.org/` answering `Location: /en/?return_to=//example.org/`)
contains the payload twice, sends the browser nowhere, and was raised as a
vulnerable open redirect on a live host before it was withdrawn. The tool reads the
Location's host now; this holds the gate to the same reading, because a gate that
confirms the same finding twice is the same false positive one step later.
"""
from __future__ import annotations

import pytest

from engine import findings, validation

PAYLOAD = "//example.org/"
TARGET = "https://help.example/?return_to=%2F%2Fexample.org%2F"


def _finding(kind="open_redirect_bypass", target=TARGET):
    return findings.make_finding(
        title="Open redirect through the return_to parameter (%s)" % PAYLOAD,
        target=target,
        severity="medium",
        kind=kind,
        detail="the parameter accepted a bypass payload and sent the browser off-site",
        tool={"id": "open_redirect_advanced_30_bypass_payload", "version": "1.0.0"},
        evidence_items=[findings.evidence(
            "request", "the payload request",
            "GET /?return_to=%2F%2Fexample.org%2F HTTP/1.1\nHost: help.example\n\n")],
    )


def _answer(status, location=None):
    headers = "HTTP/1.1 %s" % status
    if location is not None:
        headers += "\nLocation: %s" % location
    return {"status_code": status, "text": headers + "\n\npage", "excerpt": headers}


def _sender(answer):
    calls = []

    def send(request):
        calls.append(request)
        return answer

    send.calls = calls
    return send


def _validate(answer):
    result, summary = validation.validate_findings(
        [_finding()], send=_sender(answer), rate_seconds=0, allow_unstated=True)
    return result[0], summary


def test_a_same_host_location_that_carries_the_payload_is_not_a_redirect():
    """The exact withdrawal: the payload twice in a Location that stays on site."""
    only, summary = _validate(_answer(302, "https://help.example/en/?return_to=//example.org/"))
    assert only["validation"]["state"] == "not_validated"
    assert only["submittable"] is False
    assert "same host" in only["validation"]["detail"]
    assert summary["validated"] == 0


def test_a_location_on_the_payload_host_is_the_finding():
    only, summary = _validate(_answer(302, "https://example.org/landing"))
    assert only["validation"]["state"] == "validated"
    assert summary["validated"] == 1
    assert "the host the payload asked for" in only["validation"]["detail"]


def test_a_lookalike_host_is_not_the_payload_host():
    only, _ = _validate(_answer(302, "https://example.org.evil.test/"))
    assert only["validation"]["state"] == "not_validated"


def test_a_relative_location_is_not_a_redirect_off_the_site():
    only, _ = _validate(_answer(302, "/en/?return_to=//example.org/"))
    assert only["validation"]["state"] == "not_validated"
    assert "path on this site" in only["validation"]["detail"]


def test_an_answer_with_no_location_redirected_nothing():
    only, _ = _validate(_answer(200))
    assert only["validation"]["state"] == "not_validated"
    assert "no Location header" in only["validation"]["detail"]


def test_the_payload_is_read_from_the_request_not_from_the_sentence():
    """The evidence is a request line, so the destination is in its query."""
    only = _finding()
    assert validation.redirect_payload(only) == PAYLOAD
    assert validation.payload_of(only) is None


def test_the_class_is_recognised_by_the_kind_the_tool_writes():
    assert "open_redirect_bypass" in validation.REDIRECT_KINDS
    assert "open_redirect" in validation.REDIRECT_KINDS
