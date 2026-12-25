# -*- coding: utf-8 -*-
"""The claim-scope table, checked against the sample the pack is built from.

The table is evidence for a scope decision, so it is tested on the two facts the decision
turns on: a claim that requires the caller is refused while the caller is absent, and a
claim that does not require it reaches a verdict while carrying the same gaps. If either
stops being true, the table would argue the wrong scope and this fails first.
"""
from __future__ import annotations

import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for path in (BASE_DIR, os.path.join(BASE_DIR, "scripts")):
    if path not in sys.path:
        sys.path.insert(0, path)

import claim_scope  # noqa: E402


def test_the_table_names_a_verdict_and_what_each_blocked_claim_waits_on():
    result = claim_scope.scope()
    rows = {row["claim"]: row for row in result["claims"]}

    assert set(rows) == {"C-1", "C-2", "C-3"}

    c1 = rows["C-1"]
    assert c1["reaches_a_verdict"] is False
    assert c1["requires"] == "unrelated_caller"
    waiting_on = [entry["on"] for entry in c1["waits_on"]]
    assert "the caller bundle" in waiting_on
    # The record cannot carry the caller block, so the claim waits on the re-render too.
    assert "the record" in waiting_on
    assert any("legacy_unclassified" in str(entry["detail"]) for entry in c1["waits_on"]
               if entry["on"] == "the record")
    # And the missing fields are named by path, not summarised.
    gaps = " ".join(gap for entry in c1["waits_on"] if entry["on"] == "the caller bundle"
                    for gap in entry["detail"])
    for field in ("probe.caller.harness_uid", "probe.caller_chains.dumpsys.uid",
                  "probe.device.api"):
        assert field in gaps

    c2 = rows["C-2"]
    assert c2["reaches_a_verdict"] is True
    assert c2["verdict"] == "unsupported"
    # The point of the whole table: the same caller gaps, and a verdict anyway.
    assert c2["carries_caller_gaps"] is True
    assert c2["waits_on"] == []

    c3 = rows["C-3"]
    assert c3["reaches_a_verdict"] is False
    assert [entry["on"] for entry in c3["waits_on"]] == ["link L8"]


def test_the_rendered_table_says_the_refusal_is_per_claim():
    rendered = claim_scope.render(claim_scope.scope())
    assert "| C-2 | unsupported | yes | - |" in rendered
    assert "reaches a verdict (unsupported) although its run link carries the same caller gaps" in rendered
    assert "the refusal is not pack-wide" in rendered
    assert "not for the caller" in rendered
    assert "1 of 3 claims reach a verdict" in rendered


def test_the_same_scope_is_available_to_a_machine():
    result = claim_scope.scope()
    assert result["summary"]["claims"] == 3
    assert result["summary"]["with_a_verdict"] == 1
    assert result["record_carries_caller"] is False
