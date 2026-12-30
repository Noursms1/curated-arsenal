# -*- coding: utf-8 -*-
"""Composing a report, showing it, and sending it only when told to."""
from __future__ import annotations

import json

import pytest

from engine import hackerone_submit as submit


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
    }
    report.update(over)
    return report


def test_the_body_carries_the_program_the_title_and_the_severity():
    body = submit.payload(_report())
    attributes = body["data"]["attributes"]
    assert body["data"]["type"] == "report"
    assert attributes["team_handle"] == "automattic"
    assert attributes["title"] == "Permissions-Policy is not set"
    assert attributes["severity_rating"] == "low"
    assert attributes["weakness_id"] == "34"
    assert "GET https://www.tumblr.com/" in attributes["vulnerability_information"]


def test_the_text_a_person_reads_carries_the_validation_pair():
    text = submit.report_text(_report())
    assert "# Permissions-Policy is not set" in text
    assert "Request re-issued: GET https://www.tumblr.com/" in text
    assert "Response status: 200" in text
    assert "## Evidence" in text


def test_an_unvalidated_finding_is_not_ready_to_send():
    issues = submit.problems(_report(validation={"state": "could_not_validate"}))
    assert any("not validated" in issue for issue in issues)


def test_a_missing_weakness_id_stops_it_with_the_reason():
    issues = submit.problems(_report(weakness_id=None))
    assert any("weakness_id must be an id" in issue for issue in issues)


def test_a_dry_run_sends_nothing_and_shows_the_body(monkeypatch):
    def explode(*args, **kwargs):  # pragma: no cover - it must never be reached
        raise AssertionError("a dry run sent a request")

    monkeypatch.setattr("requests.post", explode)
    document = submit.dry_run(_report(), username="nsmso")
    assert document["ready"] is True
    assert document["would_send"] == "POST https://api.hackerone.com/v1/hackers/reports"
    assert document["body"]["data"]["attributes"]["team_handle"] == "automattic"
    assert document["body_bytes"] > 0


def test_send_posts_once_and_returns_what_came_back(monkeypatch):
    calls = []

    class Response:
        status_code = 201
        text = json.dumps({"data": {"id": "42", "type": "report"}})

        def json(self):
            return json.loads(self.text)

    def fake_post(url, **kwargs):
        calls.append((url, kwargs))
        return Response()

    monkeypatch.setattr("requests.post", fake_post)
    approved = submit.approval_for(_report(), approved_by="Nour", at="2026-12-30T08:00:00Z")
    result = submit.send(approved, username="nsmso", token="t")
    assert result["sent"] is True
    assert result["status"] == 201
    assert result["created_id"] == "42"
    assert result["attempts"] == 1
    assert len(calls) == 1
    assert calls[0][1]["auth"] == ("nsmso", "t")


def test_a_refused_submission_reports_the_body_and_does_not_retry(monkeypatch):
    calls = []

    class Response:
        status_code = 422
        text = '{"errors":[{"title":"Invalid weakness"}]}'

        def json(self):
            return json.loads(self.text)

    def fake_post(url, **kwargs):
        calls.append(url)
        return Response()

    monkeypatch.setattr("requests.post", fake_post)
    approved = submit.approval_for(_report(), approved_by="Nour", at="2026-12-30T08:00:00Z")
    result = submit.send(approved, username="nsmso", token="t")
    assert result["sent"] is False
    assert result["status"] == 422
    assert "Invalid weakness" in result["body"]
    assert len(calls) == 1


def test_send_refuses_a_report_that_is_not_ready(monkeypatch):
    def explode(*args, **kwargs):  # pragma: no cover
        raise AssertionError("an unready report was sent")

    monkeypatch.setattr("requests.post", explode)
    result = submit.send(_report(validation={"state": "not_validated"}),
                         username="nsmso", token="t")
    assert result["sent"] is False
    assert result["status"] is None
    assert result["problems"]


def test_a_weakness_name_resolves_against_the_programs_own_list(monkeypatch):
    monkeypatch.setattr(submit, "weaknesses",
                        lambda program, **kw: [{"id": "34", "name": "Cleartext Transmission"},
                                               {"id": "45", "name": "Cross-Site Request Forgery"}])
    assert submit.resolve_weakness("automattic", "cross-site request forgery",
                                   username="u", token="t") == "45"
    assert submit.resolve_weakness("automattic", "not a weakness",
                                   username="u", token="t") is None
