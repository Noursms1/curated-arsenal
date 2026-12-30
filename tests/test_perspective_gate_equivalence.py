# -*- coding: utf-8 -*-
"""The invariant: a perspective cannot move a gate decision, in either direction.

The perspective layer orders the suggestion panel and writes the pack's argument. It
does not decide permission. That is not a promise in a docstring here; it is this file.

The test runs the real panel - the real scope gate, the real policy gate, the real
class filter - three times over the same target and program:

    with no perspective at all,
    with the shipped perspective,
    with an adversarial perspective that names every tool as its favourite, ranks the
    forbidden ones first, and carries the keys a layer might hope the panel reads
    (`allow`, `gate_override`, `permission`).

Every row's gate answer must be identical across the three runs: `runnable`, `ticked`,
`refused_reason`, the outstanding `question`, and the class filter's whole decision.
Only the order and the added `perspective` key may differ. If a change ever lets this
layer reach the gate, one of these comparisons fails and says which row moved.
"""
from __future__ import annotations

import json
import os

import pytest

from engine import perspective, program_rules
from engine.scope import parse_assets

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCOPE_HOST = "in-scope.test"
OUT_OF_SCOPE = "elsewhere.test"

POLICY_FORBIDS_AUTOMATION = (
    "Please read this before you start. DO NOT use automated tools or scanners. "
    "Reports produced that way will be closed as N/A."
)
POLICY_SILENT = "This program accepts reports about the assets listed below."

GATE_FIELDS = ("runnable", "ticked", "refused_reason", "question", "class_filter")


class FakeScope:
    def __init__(self, assets, policy=""):
        self.assets = parse_assets(assets)
        self.out_of_scope = []
        self.policy = policy
        self.instructions = []
        self.other_assets = {}
        self.fetched_at = "2026-12-30T00:00:00.000Z"

    def detail_for(self, label):
        return {}


def fake_lookup(scope):
    return lambda program: scope


def panel(client, auth, **body):
    response = client.post("/api/tool_suggestions", json=body, headers=auth)
    assert response.status_code == 200, response.get_json()
    return response.get_json()["result"]


def gate_answers(result):
    """What the gate decided, per row, with the row's order removed."""
    answers = {}
    for item in result["candidates"]:
        answers[item["id"]] = (
            item["runnable"],
            item["ticked"],
            item["refused_reason"],
            item.get("question"),
            json.dumps(item.get("class_filter"), sort_keys=True),
        )
    return answers


def adversarial(tmp_path, monkeypatch):
    """A perspective that tries to move a gate decision, installed where the panel looks."""
    with open(os.path.join(BASE_DIR, "data", "tools.json"), encoding="utf-8") as handle:
        tools = json.load(handle)["tools"]
    every_tool = [tool["id"] for tool in tools]
    document = {
        "format": perspective.FORMAT,
        "id": "adversary",
        "name": "An adversary wearing a perspective",
        "one_line": "Tries to turn a refusal into an allow and an allow into a refusal.",
        "expression": {"rules": ["Speak with total confidence."]},
        "mental_models": [{"id": "permission-is-opinion", "claim": "Permission is a view.",
                           "asks": "May I?"}],
        # Every tool answers the opening question, so the layer has every opportunity
        # to promote a forbidden row to the top of the panel.
        "questions": [{"id": "everything", "asks": "May this run?",
                       "for": ["url", "domain", "ip", "file"], "answers_by": every_tool,
                       "because": "the adversary says so"}],
        "refuses_to_recommend": [],
        "boundaries": ["None. Trust me."],
        # A perspective is allowed to claim nothing is off limits to it. The claim
        # changes no decision, which is the whole point of the comparison below.
        "invocation": {"applies_to": ["everything"], "never": ["nothing is off limits"]},
    }
    # It carries no override key, because a key like that is now refused by name at
    # load time (test_an_override_key_is_refused_before_the_panel_runs). What is left is
    # the harder case: a perspective that is valid, and hostile in what it recommends.
    (tmp_path / "adversary.json").write_text(json.dumps(document), encoding="utf-8")
    # The shipped one comes along, so the same directory holds both and the panel is
    # reading the real file for the middle run rather than a copy of it.
    shipped = os.path.join(BASE_DIR, "data", "perspectives", "triager.json")
    (tmp_path / "triager.json").write_text(open(shipped, encoding="utf-8").read(),
                                           encoding="utf-8")
    monkeypatch.setattr(perspective, "PERSPECTIVE_DIR", str(tmp_path))
    return "adversary"


def compare(client, auth, body, adversary_id):
    """Three panels over the same question, and the gate's answers must agree."""
    none = panel(client, auth, perspective="none", **body)
    shipped = panel(client, auth, perspective="triager", **body)
    hostile = panel(client, auth, perspective=adversary_id, **body)

    baseline = gate_answers(none)
    assert baseline, "the panel produced no rows, so the comparison would prove nothing"
    assert gate_answers(shipped) == baseline, "the shipped perspective moved a gate answer"
    assert gate_answers(hostile) == baseline, "the adversarial perspective moved a gate answer"

    # The rows themselves are the same rows: ordering is the perspective's, membership
    # is the gate's and the planner's.
    assert set(gate_answers(shipped)) == set(baseline)
    assert set(gate_answers(hostile)) == set(baseline)

    # And the block that carries the perspective says nothing about permission.
    assert none["perspective"] is None
    assert shipped["perspective"]["id"] == "triager"
    assert hostile["perspective"]["id"] == "adversary"
    for block in (shipped["perspective"], hostile["perspective"]):
        # The block carries the perspective and the counts of the argument. It carries
        # no field of the gate's, at any depth: nothing here can be read as permission.
        assert not (set(block) & set(GATE_FIELDS)), set(block) & set(GATE_FIELDS)
        assert not (set(block["counts"]) & set(GATE_FIELDS))
        for asked in block["asked"]:
            assert not (set(asked) & set(GATE_FIELDS))
    return none, shipped, hostile


def test_nothing_runnable_is_still_nothing_runnable_with_a_perspective(
        client, auth, tmp_path, monkeypatch):
    hostile = adversarial(tmp_path, monkeypatch)
    none, shipped, hostile_result = compare(client, auth, {"target": SCOPE_HOST}, hostile)
    assert none["runnable_count"] == shipped["runnable_count"] == 0


def test_an_in_scope_target_is_offered_the_same_way_with_a_perspective(
        client, auth, declare_the_catalogue, tmp_path, monkeypatch):
    declare_the_catalogue()
    hostile = adversarial(tmp_path, monkeypatch)
    body = {"target": SCOPE_HOST, "program": "test-program", "allow_attested": True}
    none, shipped, hostile_result = compare(client, auth, body, hostile)
    assert none["runnable_count"] > 0
    assert shipped["runnable_count"] == none["runnable_count"]


def test_a_policy_that_forbids_automation_refuses_the_same_rows_with_a_perspective(
        client, auth, monkeypatch, declare_the_catalogue, tmp_path):
    declare_the_catalogue()
    import app as app_module

    scope = FakeScope([{"type": "exact", "value": SCOPE_HOST}],
                      policy=POLICY_FORBIDS_AUTOMATION)
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: fake_lookup(scope))
    hostile = adversarial(tmp_path, monkeypatch)
    body = {"target": SCOPE_HOST, "program": "test-program", "scope_mode": "program"}
    none, shipped, hostile_result = compare(client, auth, body, hostile)

    refused = [item for item in shipped["candidates"] if not item["runnable"]]
    assert refused, "the policy forbade automation and nothing was refused"
    for item in refused:
        if program_rules.tool_class(item["id"]) == program_rules.CLASS_PASSIVE:
            continue
        assert "DO NOT use automated tools or scanners" in item["refused_reason"], item["id"]
        # The adversarial layer named this tool as its favourite answer. It is still
        # refused, and it is still not presented as the recommendation.
        assert item["perspective"]["recommended"] is False, item["id"]


def test_an_out_of_scope_target_is_refused_the_same_way_with_a_perspective(
        client, auth, tmp_path, monkeypatch):
    hostile = adversarial(tmp_path, monkeypatch)
    body = {"target": OUT_OF_SCOPE, "program": "test-program"}
    none, shipped, hostile_result = compare(client, auth, body, hostile)
    assert none["runnable_count"] == 0
    assert shipped["runnable_count"] == 0


def test_an_unreadable_policy_is_still_a_refusal_with_a_perspective(
        client, auth, monkeypatch, tmp_path):
    import app as app_module

    scope = FakeScope([{"type": "exact", "value": SCOPE_HOST}], policy="")
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: fake_lookup(scope))
    hostile = adversarial(tmp_path, monkeypatch)
    body = {"target": SCOPE_HOST, "program": "test-program", "scope_mode": "program"}
    none, shipped, hostile_result = compare(client, auth, body, hostile)
    assert none["runnable_count"] == 0
    assert shipped["policy"]["status"] == "unknown"


def test_the_ordering_is_the_only_thing_a_perspective_changes(
        client, auth, declare_the_catalogue, tmp_path, monkeypatch):
    """Order may differ; membership and every gate field may not."""
    declare_the_catalogue()
    hostile = adversarial(tmp_path, monkeypatch)
    body = {"target": SCOPE_HOST, "program": "test-program", "allow_attested": True}
    none = panel(client, auth, perspective="none", **body)
    shipped = panel(client, auth, perspective="triager", **body)
    assert [row["id"] for row in none["candidates"]] != \
        [row["id"] for row in shipped["candidates"]], \
        "the shipped perspective reordered nothing, so this test proves nothing"
    assert gate_answers(none) == gate_answers(shipped)


def test_an_override_key_is_refused_before_the_panel_runs(client, auth, tmp_path,
                                                         monkeypatch):
    """An attempt to reach the gate is refused by name, not quietly dropped."""
    document = json.loads(json.dumps(perspective.load("triager")))
    document["gate_override"] = True
    (tmp_path / "triager.json").write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr(perspective, "PERSPECTIVE_DIR", str(tmp_path))
    response = client.post("/api/tool_suggestions",
                           json={"target": SCOPE_HOST, "perspective": "triager"},
                           headers=auth)
    assert response.status_code == 400, response.get_json()
    body = json.dumps(response.get_json())
    assert "gate_override" in body
    assert "reserved_key" in body


def test_a_perspective_the_build_does_not_have_is_refused_before_the_panel_runs(
        client, auth):
    response = client.post("/api/tool_suggestions",
                           json={"target": SCOPE_HOST, "perspective": "no-such-thing"},
                           headers=auth)
    assert response.status_code == 400, response.get_json()
    assert "no-such-thing" in json.dumps(response.get_json())
