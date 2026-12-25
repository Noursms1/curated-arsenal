# -*- coding: utf-8 -*-
"""How many doors start a step, and how many of them install the policy reading.

The failure this keeps shut: a sentence read in one place, the step executed from
another. The count is the point, so the test fails when a new route starts work and
does not take a reading - it does not quietly pass because the number it knew about
happened to be shut.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import step_doors


def test_every_route_that_starts_a_step_installs_the_reading():
    report = step_doors.enumeration(ROOT)
    assert report["doors"] >= 7, report
    assert report["open"] == [], "these routes start a step without a policy reading: %s" % (
        report["open"],)


def test_the_chain_s_own_fetch_is_a_door_and_it_is_shut():
    """A fetch inside the app's process still sends traffic: it is a door, not a detail."""
    report = step_doors.enumeration(ROOT)
    sites = {row["site"]: row for row in report["in_process"]}
    assert "engine/recon.py:run" in sites, sites
    assert sites["engine/recon.py:run"]["shut"] is True
    assert sites["engine/recon.py:run"]["guards"], "the program's rule has to reach the fetch"


def test_the_six_known_doors_are_the_ones_counted():
    report = step_doors.enumeration(ROOT)
    routes = sorted(row["route"] for row in report["doors_named"])
    assert routes == sorted([
        "/api/run_tool/<tool_id>",
        "/api/workflow/recon",
        "/api/recon",
        "/api/smart_scan",
        "/api/validate/findings",
        "/api/validate/run/<run_id>",
    ])


def test_a_path_outside_the_app_is_named_unverified_not_assumed_shut():
    report = step_doors.enumeration(ROOT)
    assert report["unverified"], "the scripts that send requests are named, not ignored"
    for row in report["unverified"]:
        assert row["verified"] is False
        assert row["why"]


def test_every_module_that_fetches_in_the_process_is_classified():
    """The layer below the doors: a module that opens a connection itself.

    Five answers, and none of them is silence: below a gated door (the gate is upstream),
    platform traffic (every host it names is the platform's own API or the state store),
    a configured control door (its destination is pinned by configuration and it carries
    instructions in and evidence out), not reachable (nothing in app.py or engine/ imports
    it, and that absence is the evidence), or untraced - and untraced fails this test.
    """
    report = step_doors.classification(ROOT)
    assert report["count"] >= 10, report
    assert report["untraced"] == [], (
        "these modules fetch and nothing says whether a door reaches them: %s"
        % (report["untraced"],))
    for row in report["modules"]:
        assert row["evidence"], row
        assert row["classification"] in ("below_a_gated_door", "platform_traffic",
                                        "not_reachable", "configured_control_door",
                                        "untraced")


def test_the_chain_below_a_door_is_named_not_assumed():
    report = step_doors.classification(ROOT)
    by_module = {row["module"]: row for row in report["modules"]}
    recon = by_module["engine.recon"]
    assert recon["classification"] == "below_a_gated_door"
    assert recon["chain"][0] == "app" and "engine.recon" in recon["chain"]
    surface = by_module.get("engine.surface")
    if surface is not None:
        assert surface["evidence"]
