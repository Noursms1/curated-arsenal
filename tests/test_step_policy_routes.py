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


# -- an approval carries for its own caller, on every route ------------------


def _two_keys(client, tmp_path):
    """Two callers, so "whose approval is this" can be asked over the app."""
    import json as _json

    from app import app
    from engine.keys import KeyStore, hash_key

    keys = {"caller-a": "key-a-0123456789abcdefghijklmn", "caller-b": "key-b-0123456789abcdefghijklmn"}
    payload = {"version": 1, "keys": [
        {"label": label, "sha256": hash_key(value), "created_at": "2026-12-22T08:00:00.000Z",
         "revoked": False} for label, value in keys.items()]}
    path = tmp_path / "two_keys.json"
    path.write_text(_json.dumps(payload), encoding="utf-8")
    app.config["ARSENAL_KEY_STORE"] = KeyStore(str(path))
    return {label: {"X-Arsenal-Key": value} for label, value in keys.items()}


def _silent_step():
    # coinbase's policy is silent on automation, so the step is approvable; vimeo's
    # forbids it, and a forbidden step is never approvable.
    return {"program": "coinbase", "scope_entry": "in-scope.test",
            "step": {"target": "in-scope.test", "kind": "tool_run", "tool": "dns_enum"}}


def test_an_approval_carries_for_its_own_caller_on_the_reading_route(client, scope_of, tmp_path,
                                                                    monkeypatch):
    """The reading route does not pass `call`, and that must not read as "nobody".

    A route that forgets it used to make the approver `None`, so the lookup found
    nothing and the step asked for an approval it already had. The approval is one
    caller's, so it carries for that caller and for nobody else.
    """
    scope_of("coinbase")
    keys = _two_keys(client, tmp_path)

    body = _silent_step()
    first = client.post("/api/step/reading", json=body, headers=keys["caller-a"])
    assert first.status_code == 200, first.get_data(as_text=True)
    assert first.get_json()["result"]["reading"]["decision"] is None, "an approval appeared before one was given"

    approved = client.post("/api/step/approve", json=body, headers=keys["caller-a"])
    assert approved.status_code == 200, approved.get_data(as_text=True)

    mine = client.post("/api/step/reading", json=body, headers=keys["caller-a"])
    decision = mine.get_json()["result"]["reading"]["decision"]
    assert decision and decision.get("approval") == "human", decision

    theirs = client.post("/api/step/reading", json=body, headers=keys["caller-b"])
    assert theirs.get_json()["result"]["reading"]["decision"] is None, "another caller's approval carried"


def _seed_approval(at_value, *, approver="caller-a", version=None, client=None, keys=None):
    """Write one approval row straight into the ledger, for the rows the app never writes."""
    from engine import step_log

    decision = {
        "approval": "human", "made_by": "user", "program": "coinbase",
        "step": {"kind": "tool_run", "id": "tool_run:dns_enum", "target": "in-scope.test",
                 "tool": "dns_enum", "question": "automated_testing"},
        "policy_version": version or {"kind": "sha256", "sha256": None},
        "at": at_value, "approver_key": approver,
    }
    step_log.record_approval(decision, store=step_log.store_from_env())


def _reading_with_version(client, keys):
    """The reading for the silent step, and the policy version it was read at."""
    body = _silent_step()
    response = client.post("/api/step/reading", json=body, headers=keys["caller-a"])
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    return body, result["reading"]["policy"]["policy_version"]


def test_an_unreadable_approval_time_is_a_named_refusal(client, scope_of, tmp_path):
    """A time nobody can read is not a time. It refuses, and the refusal says why."""
    scope_of("coinbase")
    keys = _two_keys(client, tmp_path)
    body, version = _reading_with_version(client, keys)
    _seed_approval("last Tuesday", version=version)

    refused = client.post("/api/step/reading", json=body, headers=keys["caller-a"])
    assert refused.status_code == 409, refused.get_data(as_text=True)
    error = refused.get_json()["error"]
    assert error["code"] == "approval_time_unreadable"
    assert error["detail"]["reason"] == "approval_time_unparseable"
    assert "cannot be read" in error["message"]


def test_an_approval_time_with_no_timezone_is_a_named_refusal(client, scope_of, tmp_path):
    """A naive time is not assumed to be UTC: that would invent when somebody said yes."""
    scope_of("coinbase")
    keys = _two_keys(client, tmp_path)
    body, version = _reading_with_version(client, keys)
    _seed_approval("2026-12-27T10:35:36.209", version=version)

    refused = client.post("/api/step/reading", json=body, headers=keys["caller-a"])
    assert refused.status_code == 409, refused.get_data(as_text=True)
    error = refused.get_json()["error"]
    assert error["code"] == "approval_time_unreadable"
    assert error["detail"]["reason"] == "approval_time_naive"
    assert "no timezone" in error["message"]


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
