# -*- coding: utf-8 -*-
"""The step reading over the app: shown before the step, and the approval control.

The Vimeo case is the acceptance test: a step on a program whose policy says "DO NOT use
automated tools or scanners" comes back forbidden, with that sentence, and the run route
refuses it before any tool starts. The approval control is the answer to a policy that is
silent: it exists only there, it is the person's, and the record carries the policy
version it was given under.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import pytest

import app as app_module
from conftest import TEST_KEY  # noqa: E402
from engine.scope import Asset  # noqa: E402


class FakeScope:
    def __init__(self, handle, policy):
        self.program = handle
        self.policy = policy
        self.instructions = []
        self.profile = None
        self.other_assets = {}
        self.policy_source = "data/policies/%s.md" % handle
        self.out_of_scope = []
        self.assets = [Asset(kind="exact", value="in-scope.test")]
        self.fetched_at = "2026-12-24T00:00:00Z"
        self.details = {}
        self.counts = {}


def policy_of(handle):
    with open(os.path.join(ROOT, "data", "policies", "%s.md" % handle), encoding="utf-8") as fh:
        return fh.read()


@pytest.fixture
def scope_of(monkeypatch):
    def install(handle):
        fake = FakeScope(handle, policy_of(handle))
        monkeypatch.setattr(app_module, "_scope_lookup",
                            lambda body, program: (lambda _p: fake, "hackerone"))
        return fake
    return install


def headers():
    return {"X-Arsenal-Key": TEST_KEY}


def test_the_vimeo_step_is_forbidden_with_its_sentence_before_it_runs(client, scope_of):
    scope_of("vimeo")
    response = client.post("/api/step/reading", headers=headers(), json={
        "program": "vimeo",
        "step": {"kind": "tool_run", "tool": "dns_enum", "target": "in-scope.test",
                 "label": "Subdomain enumeration"},
    })
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    reading = result["reading"]
    assert reading["verdict"] == "forbidden"
    assert "DO NOT use automated tools or scanners" in reading["quote"]
    assert result["may_run"]["run"] is False
    assert reading["inputs"]["policy"]["state"] == "live"
    assert reading["inputs"]["automation"]["state"] == "live"
    assert reading["inputs"]["scope"]["state"] == "unknown"


def test_a_permitting_program_runs_and_carries_the_rate_condition(client, scope_of):
    scope_of("amazonvrp")
    response = client.post("/api/step/reading", headers=headers(), json={
        "program": "amazonvrp",
        "step": {"kind": "tool_run", "tool": "dns_enum", "target": "in-scope.test"},
    })
    result = response.get_json()["result"]
    assert result["reading"]["verdict"] == "permitted"
    assert result["may_run"]["run"] is True
    assert "request_rate" in [c["question"] for c in result["reading"]["conditions"]]


def test_the_approval_is_absent_for_a_forbidden_step_and_asked_for_a_silent_one(
        client, scope_of):
    scope_of("vimeo")
    forbidden = client.post("/api/step/approve", headers=headers(), json={
        "program": "vimeo",
        "step": {"kind": "tool_run", "tool": "dns_enum", "target": "in-scope.test"},
    })
    assert forbidden.status_code == 409, forbidden.get_data(as_text=True)
    assert forbidden.get_json()["error"]["detail"]["reason"] == "not_approvable"

    scope_of("coinbase")
    silent = client.post("/api/step/reading", headers=headers(), json={
        "program": "coinbase",
        "step": {"kind": "tool_run", "tool": "dns_enum", "target": "in-scope.test"},
    })
    result = silent.get_json()["result"]
    assert result["reading"]["verdict"] == "not_stated"
    assert result["may_run"]["needs_approval"] is True


def test_the_approval_records_the_person_and_the_policy_version(client, scope_of):
    scope_of("coinbase")
    response = client.post("/api/step/approve", headers=headers(), json={
        "program": "coinbase",
        "step": {"kind": "tool_run", "tool": "dns_enum", "target": "in-scope.test"},
        "note": "read the policy myself",
    })
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    decision = result["reading"]["decision"]
    assert decision["approval"] == "human"
    assert decision["made_by"] == "user"
    assert decision["program"] == "coinbase"
    assert decision["step"]["tool"] == "dns_enum"
    assert decision["policy_version"]["sha256"]
    assert result["may_run"]["run"] is True
    assert result["entry"]["decision"]["approval"] == "human"


def test_the_three_programs_through_the_routes(client, scope_of, capsys):
    """The proof a report carries: the three verdicts and the panel, through the routes."""
    import json

    rows = []
    for handle in ("vimeo", "amazonvrp", "coinbase"):
        scope_of(handle)
        response = client.post("/api/step/reading", headers=headers(), json={
            "program": handle,
            "step": {"kind": "tool_run", "tool": "dns_enum", "target": "in-scope.test",
                     "label": "Subdomain enumeration"},
        })
        body = response.get_json()["result"]
        reading = body["reading"]
        row = {"program": handle, "verdict": reading["verdict"],
               "quote": (reading["quote"] or "")[:120], "may_run": body["may_run"],
               "inputs": {name: item["state"] for name, item in reading["inputs"].items()},
               "conditions": [c["question"] for c in reading["conditions"]]}
        if reading["verdict"] == "not_stated":
            approved = client.post("/api/step/approve", headers=headers(), json={
                "program": handle,
                "step": {"kind": "tool_run", "tool": "dns_enum", "target": "in-scope.test"},
            }).get_json()["result"]
            decision = approved["reading"]["decision"]
            row["approval"] = {k: decision[k] for k in ("made_by", "approval", "at", "program")}
            row["approval"]["step"] = decision["step"]
            row["approval"]["policy_version"] = decision["policy_version"]
            row["after_approval_may_run"] = approved["may_run"]["run"]
        rows.append(row)
    print(json.dumps(rows, indent=1))
    assert [row["verdict"] for row in rows] == ["forbidden", "permitted", "not_stated"]


# -- does an approval answer one question, or the step? -----------------------


def test_an_approval_for_one_silent_question_does_not_cover_another(client, scope_of):
    """An approval is consent to one act, and the act includes what was asked.

    The policy can be silent on several different things about the same step. Approving
    "the policy does not address automated testing, proceed anyway" is not the same
    answer as "the policy states no request rate, proceed anyway", and the record must
    not report the second as approved on the strength of the first.
    """
    scope_of("coinbase")
    step = {"kind": "tool_run", "tool": "dns_enum", "target": "in-scope.test"}

    approved = client.post("/api/step/approve", headers=headers(), json={
        "program": "coinbase", "step": dict(step, question="automated_testing")})
    assert approved.status_code == 200, approved.get_data(as_text=True)
    assert approved.get_json()["result"]["may_run"]["run"] is True

    other = client.post("/api/step/reading", headers=headers(), json={
        "program": "coinbase", "step": dict(step, question="request_rate")})
    result = other.get_json()["result"]
    assert result["reading"]["verdict"] == "not_stated"
    assert result["reading"]["decision"] is None, (
        "an approval given for the automated-testing question was re-applied to the "
        "request-rate question: %r" % (result["reading"]["decision"],))
    assert result["may_run"]["needs_approval"] is True
    assert result["may_run"]["run"] is False


def test_the_claim_names_the_question_that_was_approved(client, scope_of):
    """Two silent questions are two claims, or a later reading cannot tell them apart."""
    from engine import step_policy

    scope_of("coinbase")
    step = {"kind": "tool_run", "tool": "dns_enum", "target": "in-scope.test"}
    claims = {}
    for question in ("automated_testing", "request_rate", "testing_window"):
        reading = client.post("/api/step/reading", headers=headers(), json={
            "program": "coinbase", "step": dict(step, question=question)}).get_json()["result"]["reading"]
        claims[question] = step_policy.claim_of(reading)["sha256"]
    assert len(set(claims.values())) == len(claims), (
        "silent questions about the same step share one claim hash: %r" % (claims,))
