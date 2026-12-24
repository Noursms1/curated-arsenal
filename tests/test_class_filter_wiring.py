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
    """The third gate refuses rather than passing a tool nobody answered for.

    The tool here is one that is still undeclared after the 2026-12-23 batch: it
    reads a TLS endpoint and reports ciphers and protocols, the library has no
    class for that, so nobody has answered for it. It is classified passive, so
    the automation policy lets it through and the class filter is the gate that
    stops it.
    """
    response = _run(client, auth, "tls_ssl_analyzer_cert_chain_cipher_suite")
    assert response.status_code == 403, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["detail"]["reason"] == "class_needs_decision"
    assert "cannot be read well enough to clear" in error["message"]
    # The coverage travels with the refusal, so a person can see what was read. This
    # program has no profile, so what was read is nothing: 0 rows is an unread list and
    # the explanation says that rather than explaining rows that do not exist.
    coverage = error["detail"]["coverage"]
    assert {"rows", "mapped", "unmapped", "unindexed"} <= set(coverage)
    assert coverage["read"] is False
    assert "unread list" in coverage["explanation"]


def test_the_panel_shows_every_row_and_says_what_is_outstanding(client, auth,
                                                               profile):
    """The catalogue reads as decisions to be made, not as a product with a hole.

    The panel offers what the filter clears and keeps what it does not, with the
    question attached. After the 2026-12-23 batch the mix is real on both sides,
    so this asserts the two properties that must hold whatever the mix is: no row
    is dropped, and a row that cannot run says why and what is outstanding.
    """
    response = client.post("/api/tool_suggestions",
                           json={"program": PROGRAM, "allow_attested": True,
                                 "target": SCOPE_HOST},
                           headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()["result"]
    rows = {item.get("id") or item.get("tool_id"): item for item in body["candidates"]}
    assert rows, "the catalogue still has to be shown"

    for tool_id, row in rows.items():
        assert isinstance(row["runnable"], bool), tool_id
        if row["runnable"]:
            continue
        assert row["refused_reason"], "%r is refused with no reason" % tool_id
        assert row["question"], "%r is refused with no question" % tool_id

    runnable = [tool_id for tool_id, row in rows.items() if row["runnable"]]
    assert body["runnable_count"] == len(runnable), (body["runnable_count"], runnable)
    assert runnable, (
        "no row is runnable for a bare host, so the batch changed nothing here: %s"
        % {t: r.get("refused_reason") for t, r in rows.items()})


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
