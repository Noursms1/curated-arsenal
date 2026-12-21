# -*- coding: utf-8 -*-
"""A program that forbids scanners is not a dead end.

The gate that refuses an automated run already exists and already quotes the
sentence it hit (tests/test_registered_hunt_tools.py, tests/test_program_rules.py).
What this file holds is what happens after that refusal: the tools that send the
one request a person would send are still offered, and the scanners are not.

Two programs, one target, two outcomes, both asserted through the panel's own
path. If the split is not real - if the panel hands the same verdict to every
candidate - the first test offers nothing and the second offers everything, and
both assertions fail. That is the thing that has to run for this to be wrong.
"""
from __future__ import annotations

import json
import os

import pytest

from engine import program_rules, scan_planner

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOLS = json.load(open(os.path.join(BASE_DIR, "data", "tools.json"),
                       encoding="utf-8"))["tools"]
HOST = "www.acme-passive.test"

POLICY_FORBIDS_SCANNERS = (
    "Do's\n- Test accounts you own.\n\nDon'ts\n"
    "- DO NOT use automated tools or scanners. Reports as such will be closed as N/A.\n"
)
POLICY_PERMITS = (
    "Testing rules\n- Automated scanning of the in-scope assets is permitted, at a rate "
    "that does not degrade the service.\n"
)
POLICY_REPORTS_ONLY = (
    "Reports only. Nothing on this program may be tested; a report that rests on testing "
    "will be closed.\n"
)


def _scope(policy):
    from engine.hackerone_api import ProgramScope
    from engine.scope import Asset

    return ProgramScope(program="acme-passive",
                        assets=[Asset("wildcard", "acme-passive.test")],
                        out_of_scope=[], fetched_at="2026-12-21T00:00:00.000Z",
                        policy=policy)


@pytest.fixture
def two_programs(client, auth, monkeypatch):
    """The panel as the user meets it: one target, and the policy decides."""
    from engine import hackerone_api

    policies = {"acme-forbids": POLICY_FORBIDS_SCANNERS, "acme-permits": POLICY_PERMITS,
                "acme-reports": POLICY_REPORTS_ONLY}

    def fetch(program, username, token, **kwargs):
        return _scope(policies.get(program, POLICY_PERMITS))

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", fetch)
    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})

    def panel(program):
        response = client.post(
            "/api/tool_suggestions",
            json={"target": "https://" + HOST, "program": program, "scope_mode": "program"},
            headers=headers,
        )
        assert response.status_code == 200, response.get_data(as_text=True)
        result = response.get_json()["result"]
        return {item["id"]: item for item in result["candidates"]}, result

    return panel


# --------------------------------------------------------------------------
# The classes
# --------------------------------------------------------------------------
def test_the_three_classes_are_read_from_the_config_not_from_a_name():
    assert program_rules.tool_class("nuclei_scan") == program_rules.CLASS_AUTOMATED
    assert program_rules.tool_class("port_scanner_v41_final") == program_rules.CLASS_AUTOMATED
    assert program_rules.tool_class("http_security_header_scanner") == program_rules.CLASS_PASSIVE
    assert program_rules.tool_class("cookie_security_analyzer") == program_rules.CLASS_PASSIVE
    assert program_rules.tool_class("bundle_extract") == program_rules.CLASS_AUTOMATED
    # A tool nobody classified is automated, which is the direction that refuses.
    assert program_rules.tool_class("a_tool_that_does_not_exist") == program_rules.CLASS_AUTOMATED


def test_a_scanner_ban_does_not_bind_a_passive_tool_and_does_bind_a_scanner():
    passive = program_rules.check(POLICY_FORBIDS_SCANNERS, None, program_rules.CLASS_PASSIVE)
    automated = program_rules.check(POLICY_FORBIDS_SCANNERS, None, program_rules.CLASS_AUTOMATED)
    assert passive["status"] == "allowed"
    assert automated["status"] == "blocked"
    # and the refusal still names the sentence, not a category
    assert "DO NOT use automated tools or scanners" in automated["message"]


def test_a_program_that_forbids_testing_forbids_the_passive_request_too():
    """The split exempts a passive tool from the scanner ban, not from every ban."""
    verdict = program_rules.check(POLICY_REPORTS_ONLY, None, program_rules.CLASS_PASSIVE)
    assert verdict["status"] == "blocked"
    assert "reports" in verdict["message"].lower()


# --------------------------------------------------------------------------
# The panel, under both policies
# --------------------------------------------------------------------------
def test_a_program_that_forbids_scanners_offers_the_passive_tools(two_programs):
    candidates, result = two_programs("acme-forbids")

    offered = [tool_id for tool_id, item in candidates.items() if item["runnable"]]
    assert offered, "a program that forbids scanners was a dead end"
    for tool_id in offered:
        assert program_rules.tool_class(tool_id) == program_rules.CLASS_PASSIVE, tool_id

    # The scanners are there and refused, and the refusal quotes the sentence.
    refused = {tool_id: item for tool_id, item in candidates.items() if not item["runnable"]}
    scanners = [tool_id for tool_id in refused
                if program_rules.tool_class(tool_id) == program_rules.CLASS_AUTOMATED]
    assert scanners, "no automated tool was listed, so the refusal was not exercised"
    for tool_id in scanners:
        assert "DO NOT use automated tools or scanners" in (
            refused[tool_id]["refused_reason"] or ""), tool_id

    # The panel says which verdict each class got, in the policy's own words.
    by_class = result["policy_by_class"]
    assert by_class[program_rules.CLASS_AUTOMATED]["status"] == "blocked"
    assert by_class[program_rules.CLASS_PASSIVE]["status"] == "allowed"


def test_a_program_that_permits_scanning_offers_the_scanners_and_no_substitution(two_programs, declare_the_catalogue):
    declare_the_catalogue()
    candidates, result = two_programs("acme-permits")

    offered = [tool_id for tool_id, item in candidates.items() if item["runnable"]]
    assert offered, "a program that permits scanning offered nothing"
    # Every candidate is runnable: there is nothing to substitute for, because
    # nothing was refused. A panel that offered the passive set here as well
    # would be offering it for no reason.
    assert all(item["runnable"] for item in candidates.values()), \
        {tool_id: item["refused_reason"] for tool_id, item in candidates.items()
         if not item["runnable"]}
    assert any(program_rules.tool_class(tool_id) == program_rules.CLASS_AUTOMATED
               for tool_id in offered)
    assert result["policy_by_class"][program_rules.CLASS_AUTOMATED]["status"] == "allowed"


def test_the_two_programs_do_not_get_the_same_list(two_programs, declare_the_catalogue):
    declare_the_catalogue()
    """The whole point: if the verdict ignores the class, these two are identical."""
    forbids, _ = two_programs("acme-forbids")
    permits, _ = two_programs("acme-permits")
    forbids_offered = {tool_id for tool_id, item in forbids.items() if item["runnable"]}
    permits_offered = {tool_id for tool_id, item in permits.items() if item["runnable"]}
    assert forbids_offered != permits_offered
    assert forbids_offered < permits_offered, (
        "the forbidding program offered something the permitting one did not: "
        "%s" % (forbids_offered - permits_offered))


# --------------------------------------------------------------------------
# The run gate, not only the panel
# --------------------------------------------------------------------------
def test_the_run_gate_lets_the_passive_tool_through_and_still_refuses_the_scanner(profile, 
        client, auth, monkeypatch):
    """The panel and the run must agree, or the panel is offering what the run refuses."""
    from app import runner as app_runner
    from engine import hackerone_api

    monkeypatch.setattr(hackerone_api, "fetch_program_scope",
                        lambda p, u, t, **k: _scope(POLICY_FORBIDS_SCANNERS))
    monkeypatch.setattr(app_runner, "run_tool", lambda *a, **k: {
        "status": "ok", "exit_code": 0,
        "stdout": json.dumps({"tool": "http_security_header_scanner",
                              "status": "completed", "findings": [],
                              "diagnostics": [], "results": {}}),
        "stderr": "", "duration_ms": 1})

    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})

    passive = client.post("/api/run_tool/http_security_header_scanner",
                          json={"program": "acme-forbids", "scope_mode": "program",
                                "args": ["https://" + HOST]},
                          headers=headers)
    assert passive.status_code == 200, passive.get_data(as_text=True)

    scanner = client.post("/api/run_tool/nuclei_scan",
                          json={"program": "acme-forbids", "scope_mode": "program",
                                "args": ["https://" + HOST]},
                          headers=headers)
    assert scanner.status_code == 403, scanner.get_data(as_text=True)
    detail = scanner.get_json()["error"]
    assert detail["detail"]["reason"] == "program_rule_forbidden"
    assert "DO NOT use automated tools or scanners" in detail["message"]
