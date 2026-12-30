# -*- coding: utf-8 -*-
"""The pipeline runs only the hosts the route approved, and refuses the rest by name.

The debt was that the pipeline built its own scope from the plan's arguments, so a target
was approved because it had been requested. What it runs is now the intersection of what
the plan names and what the route's own `call.authorize` admitted, and a host outside that
intersection is refused before the tool starts, with its name in the answer.
"""
from __future__ import annotations

import pytest

from conftest import PROGRAM, SCOPE_HOST

from engine import pipeline

# The account question, answered for these tests: they are about the policy gate, the
# rate and the headers, and every plan they make carries this decision so the run path
# is not refusing them for a reason the test is not about.
ELIGIBILITY = {
    "reader": "scan_eligibility/1",
    "handle": "acme",
    "verdict": "allowed",
    "reason": "allowed",
    "note": "",
    "unknown": [],
    "evidence": {},
}


@pytest.fixture(autouse=True)
def _eligibility_decision(monkeypatch):
    real = pipeline.plan

    def plan(*args, **kwargs):
        kwargs.setdefault("eligibility", ELIGIBILITY)
        return real(*args, **kwargs)

    monkeypatch.setattr(pipeline, "plan", plan)



def planned(*argv):
    return {
        "state": "ready",
        # The account question is answered by the fixture above; the plan this file
        # builds by hand carries it, because a plan without it does not run.
        "eligibility": ELIGIBILITY,
        "checks": [{"check_id": "check-1", "tool_id": "cidr_subnet_calculator",
                    "tool_name": "CIDR calculator", "tool_version": "1.0.0",
                    "argv": list(argv),
                    "url": argv[0] if argv else "",
                    "endpoint": argv[0] if argv else "", "_ready_at": 0}],
        "limits": {"max_requests": 1, "workers": 1, "check_timeout_seconds": 5,
                   "per_host_per_minute": 60},
    }


def run(plan, approved):
    calls = []

    def runner_fn(script, argv, **kwargs):
        calls.append(kwargs)
        return {"status": "ok", "findings": [], "stdout": "", "stderr": ""}

    outcome = pipeline.run(plan, approved_hosts=approved, target=SCOPE_HOST,
                           runner_fn=runner_fn, script_for=lambda tool_id: "/tmp/x.py",
                           sleeper=lambda seconds: None)
    return outcome, calls


def test_a_host_in_the_plan_and_not_in_the_approval_is_refused_by_name():
    outcome, calls = run(planned("https://elsewhere.test/x"), [SCOPE_HOST])
    assert calls == [], "the tool ran for a host that was never approved"
    assert outcome["results"][0]["status"] == "not_checked"
    assert "elsewhere.test" in outcome["results"][0]["reason"]
    assert any("elsewhere.test" in str(entry) for entry in outcome["diagnostics"])


def test_an_approved_host_runs_with_that_host_as_the_scope():
    outcome, calls = run(planned("https://%s/x" % SCOPE_HOST), [SCOPE_HOST])
    assert calls, "the approved host did not run"
    assert calls[0]["scope_hosts"] == [SCOPE_HOST]


def test_no_approval_means_nothing_is_allowed():
    outcome, calls = run(planned("https://%s/x" % SCOPE_HOST), None)
    assert calls == []
    assert outcome["results"][0]["status"] == "not_checked"
    assert "outside the approved scope" in outcome["results"][0]["reason"]


def test_the_refusal_is_reached_through_the_public_door(client, auth, monkeypatch, profile,
                                                       policy_read_named_nothing):
    """A plan naming an out-of-scope host is refused through /api/smart_scan.

    The plan is built inside the route, so the test hands the planner a plan whose check
    names a host the engagement does not cover: the refusal has to come from the pipeline,
    after the route's own authorisation, and the runner must never be called.
    """
    import app as app_module

    calls = []

    def fake_plan(target, tools):
        # `plan_for_target` returns [{"tool", "argv"}]; the route builds the pipeline
        # plan from it, so the check's arguments are the ones this test controls.
        tool = app_module.registry().get("cidr_subnet_calculator")
        return [{"tool": tool, "argv": ["https://not-in-scope.test/x"]}]

    monkeypatch.setattr(app_module.scan_planner, "plan_for_target", fake_plan)
    # This test is about the pipeline's scope check, not the policy gate in front of it.
    monkeypatch.setattr(app_module, "_policy_gate_or_deny",
                        lambda *args, **kwargs: {"state": "read", "sentence": "Allowed."})
    monkeypatch.setattr(app_module.runner, "run_tool",
                        lambda script, argv, **kwargs: calls.append(kwargs) or {"status": "ok"})

    response = client.post("/api/smart_scan",
                           json={"target": SCOPE_HOST, "program": PROGRAM}, headers=auth)
    body = response.get_data(as_text=True)
    assert response.status_code in (200, 403, 500), body
    assert "not-in-scope.test" in body, body
    assert calls == [], "a tool ran for a host the route never approved"
