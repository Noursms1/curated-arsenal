# -*- coding: utf-8 -*-
"""The class filter at the two surfaces a person meets: the panel and the run.

The filter is a decision function; these are the tests that it is consulted, and
that its answer is legible. A tool whose output classes nobody has declared is
not hidden and not run: the panel says what is outstanding and the route refuses.
"""
from __future__ import annotations

import json

from conftest import PROGRAM, SCOPE_HOST


def _run(client, auth, tool_id, extra=None):
    body = {"program": PROGRAM, "allow_attested": True,
            "scope_entry": SCOPE_HOST, "args": [SCOPE_HOST]}
    body.update(extra or {})
    return client.post("/api/run_tool/%s" % tool_id, json=body, headers=auth)


def test_the_route_refuses_a_tool_whose_output_classes_nobody_declared(client, auth):
    """The third gate refuses rather than passing a tool nobody answered for."""
    response = _run(client, auth, "crtsh")
    assert response.status_code == 403, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["detail"]["reason"] == "class_needs_decision"
    assert "cannot be read well enough to clear" in error["message"]
    # The coverage travels with the refusal, so a person can see what was read.
    coverage = error["detail"]["coverage"]
    assert {"rows", "mapped", "unmapped", "unindexed"} <= set(coverage)
    # The numbers carry the sentence that makes them readable.
    assert "no library class corresponds to the line" in coverage["explanation"]


def test_the_panel_keeps_the_undeclared_row_and_says_what_is_outstanding(client, auth,
                                                                         profile):
    """The catalogue reads as decisions to be made, not as a product with a hole."""
    response = client.post("/api/tool_suggestions",
                           json={"program": PROGRAM, "allow_attested": True,
                                 "target": SCOPE_HOST},
                           headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()["result"]
    rows = {item.get("id") or item.get("tool_id"): item for item in body["candidates"]}
    assert rows, "the catalogue still has to be shown"
    # Nothing in this catalogue is declared except the header scanner, and the
    # header scanner is not what a bare host offers first, so every row here is
    # an outstanding decision - and every one of them is shown, with the reason.
    undeclared = [(tool_id, row) for tool_id, row in rows.items()
                  if tool_id != "http_security_header_scanner"]
    assert undeclared, rows.keys()
    for tool_id, row in undeclared:
        assert row["runnable"] is False, tool_id
        assert "no declared output classes" in row["refused_reason"]
        assert row["question"], "the panel has to say what the decision is"
    # One tool in the catalogue has been answered for, and it is the only one
    # the panel offers.
    runnable = [tool_id for tool_id, row in rows.items() if row["runnable"]]
    assert runnable == ["http_security_header_scanner"], runnable
    assert body["runnable_count"] == 1


def test_a_declared_tool_runs_and_its_record_carries_the_coverage(client, auth,
                                                                  declare_tools, profile,
                                                                  monkeypatch):
    """A decision that carries coverage into nothing is the counter beside the list."""
    from app import runner

    declare_tools("crtsh")
    monkeypatch.setattr(runner, "run_tool", lambda *a, **k: {
        "status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
        "stdout": json.dumps({"findings": []})})
    response = _run(client, auth, "crtsh")
    assert response.status_code == 200, response.get_data(as_text=True)
    decision = response.get_json()["result"]["class_filter"]
    assert decision["decision"] in ("passes", "partial")
    assert {"rows", "mapped", "unmapped", "unindexed"} <= set(decision["coverage"])
    assert decision["coverage"]["explanation"]

    kept = client.get("/api/history/target",
                      query_string={"program": PROGRAM, "target": SCOPE_HOST},
                      headers=auth).get_json()["result"]
    context = (kept.get("run") or {}).get("context") or []
    recorded = [item for item in context if item.get("kind") == "class_filter"]
    assert recorded, "the run record must carry the class decision"
    assert {"rows", "mapped", "unmapped", "unindexed"} <= set(recorded[0]["coverage"])
    assert recorded[0]["coverage"]["explanation"], (
        "the record must explain the numbers in place, not leave a reader to a doc")


def test_two_tools_in_the_same_class_can_get_different_verdicts(declare_tools):
    """The panel's answer is per tool, not per tool class."""
    from engine import class_filter

    declare_tools("http_security_header_scanner",
                  classes=("missing_security_header",))
    declared = class_filter.decide("http_security_header_scanner", [])
    undeclared = class_filter.decide("cookie_security_analyzer", [])
    assert declared["decision"] in ("passes", "partial")
    assert undeclared["decision"] == class_filter.NEEDS_DECISION


def test_the_same_tool_on_two_profiles_can_get_different_verdicts(monkeypatch):
    """The program's own list is an input, not a constant."""
    from engine import class_filter

    document = json.loads(json.dumps(class_filter.load_declarations()))
    document["tools"]["header_scanner"] = {"action": "read",
                                           "output_classes": ["missing_security_header"]}
    monkeypatch.setattr(class_filter, "load_declarations", lambda: document)
    rejecting = [{"quote": "Missing HTTP security headers with no significant security impact.",
                  "class": "missing_security_header"}]
    assert class_filter.decide("header_scanner", rejecting)["decision"] == class_filter.FILTERED
    assert class_filter.decide("header_scanner", [])["decision"] == class_filter.PASSES


def test_an_edited_declaration_is_recomputed_rather_than_served(monkeypatch):
    """A verdict is a function of the declaration, so editing it changes the answer."""
    from engine import class_filter

    base = json.loads(json.dumps(class_filter.load_declarations()))
    base["tools"]["header_scanner"] = {"action": "read",
                                       "output_classes": ["missing_security_header"]}
    monkeypatch.setattr(class_filter, "load_declarations", lambda: base)
    rejecting = [{"quote": "Missing HTTP security headers with no significant security impact.",
                  "class": "missing_security_header"}]
    first = class_filter.decide("header_scanner", rejecting)
    assert first["decision"] == class_filter.FILTERED

    edited = json.loads(json.dumps(base))
    edited["tools"]["header_scanner"]["output_classes"] = ["open_redirect"]
    monkeypatch.setattr(class_filter, "load_declarations", lambda: edited)
    second = class_filter.decide("header_scanner", rejecting)
    assert second["decision"] == class_filter.PASSES, second
