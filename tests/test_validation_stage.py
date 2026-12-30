# -*- coding: utf-8 -*-
"""Validation is a stage of the run, not an endpoint somebody calls afterwards.

A run that hands back a finding without a state has handed back a candidate
presented as a result. These tests hold the stage to the limits the run itself
was planned under: the program's policy gate, the run's rate, what is left of its
request cap, and the stop condition a suspended run carries.
"""
from __future__ import annotations

import json

import pytest

from conftest import PROGRAM, SCOPE_HOST
from engine import findings, pipeline, validation

ELIGIBILITY = {
    "reader": "scan_eligibility/1",
    "handle": "acme",
    "verdict": "allowed",
    "reason": "allowed",
    "note": "",
    "unknown": [],
    "evidence": {},
}


TOOLS = [{"id": "xss_reflected", "name": "XSS Reflected", "deprecated": False}]
CONTRACTS = {
    "xss_reflected": {
        "inputs": [
            {"kind": "positional", "name": "target", "required": True, "type": "string"},
            {"kind": "flag", "name": "parameter", "flags": ["--param"], "type": "string"},
        ]
    }
}
# A program whose requirements were read, and which says it requires no header.
NO_HEADER = {"required_headers": {"headers": {}, "problems": [], "explicitly_none": True}}
FORBIDDEN = {"handle": "acme", "name": "Acme",
             "automation": {"state": "forbidden",
                            "quote": "Automated scanning is not permitted.",
                            "section": "Rules"}}
def _hours_ago(hours):
    """An ISO instant a few hours back: a reading inside the freshness limit."""
    import datetime

    moment = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


ALLOWED = dict(NO_HEADER, **{
    "handle": "acme", "name": "Acme",
    # The reading this posture came from, dated. Without it the profile is undated
    # and the gate refuses the run before the stage under test is reached.
    "source": {"fetched_at": _hours_ago(2), "retrieved_via": "test fixture"},
    "automation": {"state": "allowed",
                   "quote": "Automated scanning of the in-scope assets is permitted.",
                   "section": "Rules"}})

PAYLOAD = "<script>alert(1)</script>"
FINDING = {
    "title": "Reflected script in q",
    "severity": "high",
    "kind": "xss_reflected",
    "detail": PAYLOAD,
    "checked": "sent the payload in q and read the same response",
    "evidence": [{"kind": "request", "label": "the payload request",
                  "excerpt": "GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1\n"
                             "Host: app.example"}],
}

STILL_REFLECTED = {"status_code": 200,
                   "text": "HTTP/1.1 200 OK\n\n<p>%s</p>" % PAYLOAD,
                   "excerpt": "HTTP/1.1 200 OK\n\n<p>%s</p>" % PAYLOAD}
GONE = {"status_code": 200, "text": "HTTP/1.1 200 OK\n\n<p>nothing here</p>",
        "excerpt": "HTTP/1.1 200 OK\n\n<p>nothing here</p>"}


def _report(entries=None):
    return {
        "target": "app.example",
        "host": "app.example",
        "apex": "example",
        "test_plan": {"entries": entries if entries is not None else [{
            "tool_id": "xss_reflected", "endpoint": "/", "parameter": "q",
            "parameter_in": "query", "method": "GET", "capability": "xss",
            "check": "text", "why": "a reflected parameter is where a script lands",
        }]},
    }


def _plan(**kwargs):
    kwargs.setdefault("profile", ALLOWED)
    kwargs.setdefault("allow_unstated_posture", True)
    kwargs.setdefault("eligibility", ELIGIBILITY)
    return pipeline.plan(_report(), TOOLS, contracts=CONTRACTS, detection_only=False,
                         **kwargs)


def _runner(payload=None):
    def run(script, argv, timeout=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "timed_out": False, "duration_ms": 1,
                "stdout": json.dumps({"findings": [payload or FINDING]}), "stderr": ""}

    return run


def _sender(answer):
    calls = []

    def send(request):
        calls.append(request)
        return answer

    send.calls = calls
    return send


def _one_finding():
    return findings.from_tool_output({"id": "xss_reflected", "version": "1"},
                                     "app.example", {"findings": [FINDING]})[0]


# ------------------------------------------------------------- inside the run
def test_a_run_hands_back_a_state_for_every_finding_it_collected():
    """The stage is part of the run, so nothing leaves it as a bare candidate."""
    send = _sender(STILL_REFLECTED)
    outcome = pipeline.run(_plan(), approved_hosts=["app.example"], target="app.example", runner_fn=_runner(),
                           validation_send=send, sleeper=lambda seconds: None)
    assert outcome["validation"]["stage"] == "run"
    assert outcome["validation"]["total"] == 1
    assert outcome["validation"]["validated"] == 1
    assert outcome["findings"][0]["validation"]["state"] == "validated"
    assert outcome["findings"][0]["submittable"] is True
    # One request, the one the finding recorded.
    assert len(send.calls) == 1
    assert send.calls[0]["url"] == "https://app.example/?q=%3Cscript%3Ealert(1)%3C/script%3E"
    assert "1 finding" in outcome["sentence"]
    assert "1 validated" in outcome["sentence"]


def test_a_finding_that_no_longer_reproduces_is_not_validated_by_the_run():
    send = _sender(GONE)
    outcome = pipeline.run(_plan(), approved_hosts=["app.example"], target="app.example", runner_fn=_runner(),
                           validation_send=send, sleeper=lambda seconds: None)
    only = outcome["findings"][0]
    assert only["validation"]["state"] == "not_validated"
    assert only["submittable"] is False
    assert outcome["validation"]["not_validated"] == 1
    assert "Not submittable" in only["report_block"]


def test_a_run_that_found_nothing_sends_nothing():
    send = _sender(STILL_REFLECTED)
    outcome = pipeline.run(_plan(), approved_hosts=["app.example"], target="app.example", runner_fn=_runner({"findings": []}),
                           validation_send=send, sleeper=lambda seconds: None)
    assert send.calls == []
    assert outcome["validation"] is None


# ------------------------------------------------------------ the same gate
def test_a_forbidden_program_gets_no_validation_request_and_says_so():
    """The stage asks the program the question the plan asked, and obeys it."""
    send = _sender(STILL_REFLECTED)
    planned = {"limits": {"per_host_per_minute": 4}, "profile": FORBIDDEN,
               "headers": {}, "gate": {"status": "blocked"}}
    validated, summary = pipeline._validation_stage(
        planned, [_one_finding()], requests_sent=0, request_cap=10,
        send=send, sleeper=lambda seconds: None)
    assert send.calls == []
    assert summary["program_prohibits"] is True
    assert summary["requests_used"] == 0
    assert summary["could_not_validate"] == 1
    assert validated[0]["validation"]["reason"] == validation.PROGRAM_PROHIBITS
    assert "Not submittable" in validated[0]["report_block"]


# ------------------------------------------------------ the run's own limits
def test_the_stage_spends_only_what_the_run_has_left_of_its_cap():
    send = _sender(STILL_REFLECTED)
    planned = {"limits": {"per_host_per_minute": 4}, "profile": ALLOWED,
               "headers": {}, "gate": {"status": "allowed"},
               "allow_unstated_posture": True}
    validated, summary = pipeline._validation_stage(
        planned, [_one_finding()], requests_sent=10, request_cap=10,
        send=send, sleeper=lambda seconds: None)
    assert send.calls == []
    assert summary["request_budget"] == 0
    assert validated[0]["validation"]["reason"] == validation.CAP_REACHED


def test_the_stage_never_sends_faster_than_the_run_was_planned_to():
    """One request a second is the floor; the run's rate is the ceiling."""
    slept = []
    planned = {"limits": {"per_host_per_minute": 2}, "profile": ALLOWED,
               "headers": {}, "gate": {"status": "allowed"},
               "allow_unstated_posture": True}
    pipeline._validation_stage(planned, [_one_finding(), dict(_one_finding(), id="b")],
                               requests_sent=0, request_cap=10,
                               send=_sender(GONE), sleeper=slept.append)
    assert slept == [30.0], slept


def test_a_suspended_run_sends_no_validation_request():
    """The stop condition is the run's, and it outlives the checks it stopped."""
    send = _sender(STILL_REFLECTED)
    planned = {"limits": {"per_host_per_minute": 4}, "profile": ALLOWED,
               "headers": {}, "gate": {"status": "allowed"},
               "allow_unstated_posture": True}
    validated, summary = pipeline._validation_stage(
        planned, [_one_finding()], requests_sent=3, request_cap=10,
        halted={"signal": "the target answered slower than its baseline"},
        send=send, sleeper=lambda seconds: None)
    assert send.calls == []
    assert summary["requests_used"] == 0
    assert "slower than its baseline" in summary["suspended"]
    assert validated[0]["validation"]["state"] == "could_not_validate"
    assert "suspended" in validated[0]["validation"]["detail"]


# ------------------------------------------------------------- through a route
def _scan(client, auth, monkeypatch, answer):
    from app import runner

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": [dict(FINDING, target=SCOPE_HOST)]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    monkeypatch.setattr(validation, "_default_send", lambda request: answer)
    response = client.post("/api/smart_scan",
                           json={"target": SCOPE_HOST, "program": PROGRAM,
                                 "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    return response.get_json()["result"]


def test_a_scan_returns_its_findings_validated_and_keeps_the_state(client, auth, monkeypatch):
    result = _scan(client, auth, monkeypatch, STILL_REFLECTED)
    assert result["validation"]["stage"] == "run"
    assert result["validation"]["total"] == 1
    assert result["validation"]["validated"] == 1
    assert result["findings"][0]["validation"]["state"] == "validated"

    kept = client.get("/api/history/run/%s" % result["run_id"], headers=auth)
    assert kept.status_code == 200, kept.get_data(as_text=True)
    stored = kept.get_json()["result"]["run"]["findings"][0]
    assert stored["validation"]["state"] == "validated"
