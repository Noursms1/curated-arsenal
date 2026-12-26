# -*- coding: utf-8 -*-
"""The run record keeps the scope a check ran under, and every connection judged on it.

The question a later reader asks is "how many connections were refused for scope, against
how many were judged" - and a record that held only refusals could never answer it. So each
check carries its scope: where the list came from, what it was, and every connection with
its verdict, allowed ones included, with an error code drawn from a closed set.
"""
from __future__ import annotations

import app as app_module


JUDGED = [
    {"host": "in-scope.test", "port": 443, "verdict": "allowed", "cause": None},
    {"host": "elsewhere.test", "port": 443, "verdict": "refused",
     "cause": "outside_approved_scope"},
]


def test_the_record_keeps_the_allow_decision_as_well_as_the_refusal():
    record = app_module._scope_record(["in-scope.test"], app_module.SCOPE_RULE_SINGLE, JUDGED)
    assert record["source"] == app_module.SCOPE_RULE_SINGLE
    assert record["entries"] == ["in-scope.test"]
    assert record["allowed"] == 1 and record["refused"] == 1
    verdicts = [(row["host"], row["verdict"], row["error_code"]) for row in record["judged"]]
    assert verdicts == [
        ("in-scope.test", "allowed", None),
        ("elsewhere.test", "refused", app_module.SCOPE_REFUSED),
    ]


def test_every_error_code_is_from_the_closed_set():
    record = app_module._scope_record(["a.test"], app_module.SCOPE_RULE_SINGLE, JUDGED)
    for row in record["judged"]:
        assert row["error_code"] in app_module.SCOPE_ERROR_CODES + (app_module.SCOPE_ALLOWED,)


def test_the_hash_is_over_the_entries_in_a_fixed_order():
    one = app_module._scope_record(["b.test", "a.test"], app_module.SCOPE_RULE_SINGLE)
    two = app_module._scope_record(["a.test", "b.test"], app_module.SCOPE_RULE_SINGLE)
    assert one["hash"] == two["hash"]
    three = app_module._scope_record(["a.test"], app_module.SCOPE_RULE_SINGLE)
    assert three["hash"] != one["hash"]
    empty = app_module._scope_record([], app_module.SCOPE_RULE_SINGLE)
    assert empty["hash"] is None


def test_a_count_is_not_a_log_and_does_not_become_one():
    record = app_module._scope_record(["a.test"], app_module.SCOPE_RULE_SINGLE, 7)
    assert record["judged"] == []
    assert record["allowed"] == 0 and record["refused"] == 0


def test_the_chain_and_the_scans_each_carry_their_own_scope():
    report = {"steps": {"subdomains": {"state": "answered"}},
              "egress": {"guard_connections": JUDGED}}
    scans = [{"tool_id": "xss_reflected", "tool_version": "1", "status": "ok",
              "guard": [{"host": "deep.wild.test", "port": 443, "verdict": "allowed"}]}]
    tools = app_module._history_tools(
        report, scans,
        chain_scope=(["in-scope.test", "*.wild.test"], app_module.SCOPE_RULE_PROGRAM),
        scan_scope=(["in-scope.test"], app_module.SCOPE_RULE_SINGLE))
    assert [tool["id"] for tool in tools] == ["recon", "xss_reflected"]
    assert tools[0]["scope"]["source"] == app_module.SCOPE_RULE_PROGRAM
    assert tools[0]["scope"]["allowed"] == 1 and tools[0]["scope"]["refused"] == 1
    assert tools[1]["scope"]["source"] == app_module.SCOPE_RULE_SINGLE
    assert tools[1]["scope"]["judged"] == [
        {"host": "deep.wild.test", "port": 443, "verdict": "allowed",
         "error_code": None, "cause": None}]
    assert tools[0]["scope"]["hash"] != tools[1]["scope"]["hash"], (
        "the chain ran under the program's scope and the scan under one host; the record "
        "says so rather than sharing one list")


def test_a_tool_entry_without_a_scope_says_nothing_rather_than_something_false():
    report = {"steps": {"subdomains": {"state": "answered"}}}
    tools = app_module._history_tools(report, [{"tool_id": "xss_reflected", "status": "ok"}])
    assert "scope" not in tools[0]
    assert "scope" not in tools[1]


def test_a_check_refused_before_it_started_is_kept_with_its_own_code():
    report = {"steps": {"subdomains": {"state": "answered"}}}
    scans = [{"tool_id": "xss_reflected", "status": "error",
              "error_code": app_module.SCOPE_NOT_APPROVED, "target": "elsewhere.test"}]
    tools = app_module._history_tools(
        report, scans, scan_scope=(["in-scope.test"], app_module.SCOPE_RULE_SINGLE))
    judged = tools[1]["scope"]["judged"]
    assert judged == [{"host": "elsewhere.test", "port": None, "verdict": "refused",
                       "error_code": app_module.SCOPE_NOT_APPROVED, "cause": None}]
    assert tools[1]["scope"]["refused"] == 1 and tools[1]["scope"]["allowed"] == 0
