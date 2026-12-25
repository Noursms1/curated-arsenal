# -*- coding: utf-8 -*-
"""Targeted DEX cross-references around manifest entry points, on the corpus in the repo.

Three APKs, three different answers, and the differences are the point:

  * `tests/fixtures/dex_code/planted.apk` - an exported activity that reaches a WebView
    bridge and a service that reaches `Runtime.exec`, `MessageDigest` and OkHttp, all at
    one hop, so a reading that returns nothing fails;
  * `tests/fixtures/dex_code/clean.apk` - the same manifest with no code at all: the
    entry points are reported as not in this reading rather than as absent, and nothing
    is claimed about what they reach;
  * `cases/proof-pack-sample/sample.apk` - the sample the proof pack quotes: the exported
    activity resolves by descriptor, reaches no sink family, and every call it makes is
    named as a boundary because the owner is not a class this reading holds.

A synthetic index covers what a corpus cannot: the depth cut-off, a reflective call, a
native method, and a self-reference that must not be counted as somebody reaching in.
"""
from __future__ import annotations

import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from engine import dex_references  # noqa: E402

PLANTED = os.path.join(BASE_DIR, "tests", "fixtures", "dex_code", "planted.apk")
CLEAN = os.path.join(BASE_DIR, "tests", "fixtures", "dex_code", "clean.apk")
SAMPLE = os.path.join(BASE_DIR, "cases", "proof-pack-sample", "sample.apk")


def _point(report, name):
    for point in report["entry_points"]:
        if point["name"].endswith(name):
            return point
    raise AssertionError("no entry point named %s in %r"
                         % (name, [p["name"] for p in report["entry_points"]]))


def test_an_exported_activity_and_its_service_reach_the_families_they_reach():
    report = dex_references.analyse_apk(PLANTED)
    activity = _point(report, "MainActivity")
    service = _point(report, "SyncService")

    assert activity["exported"] is True
    assert service["exported"] is False
    assert activity["code_in_this_reading"] is True
    # The manifest package and the class package differ in this fixture, and the reading
    # says how it matched rather than reporting the component as absent.
    assert activity["matched_by"] == "simple_name"

    assert {sink["family"] for sink in activity["sinks"]} == {"webview_bridge"}
    assert {sink["family"] for sink in service["sinks"]} == {
        "process_execution", "cryptography", "network"}
    for sink in service["sinks"]:
        assert sink["depth"] == 1
        assert sink["via"].startswith("SyncService.")


def test_a_container_with_no_code_claims_nothing_about_its_entry_points():
    report = dex_references.analyse_apk(CLEAN)
    for point in report["entry_points"]:
        assert point["code_in_this_reading"] is False
        assert point["matched_by"] is None
        assert point["sinks"] == []
    assert report["counts"]["methods_with_code"] == 0
    # The reading says which DEXes it read, so "nothing" is bounded by what was opened.
    assert report["dex_names"]
    assert "read " in report["limits"]["dex_coverage"]


def test_the_proof_packs_own_sample_reaches_no_family_and_says_why():
    report = dex_references.analyse_apk(SAMPLE)
    activity = _point(report, "ShareReceiverActivity")
    assert activity["matched_by"] == "descriptor"
    assert activity["sinks"] == []
    assert activity["boundaries"], activity["boundaries"]
    assert all("not a class this reading holds" in boundary["why"]
               for boundary in activity["boundaries"])
    # Its own calls to setResult and finish are self-references, not somebody reaching in.
    assert activity["referenced_by_count"] == 0
    assert activity["self_references"] >= 1


def _index(methods):
    """A hand-built index, so a limit can be tested without a container."""
    index = {"methods": {}, "by_class": {}, "referenced_by": {}, "without_code": [],
             "native": []}
    for (klass, name, returns), record in methods.items():
        key = (klass, name, returns)
        index["methods"][key] = record
        index["by_class"].setdefault(klass, []).append(key)
        for owner, member, _ in record["calls"]:
            index["referenced_by"].setdefault(owner, []).append(
                {"class": klass, "method": name, "member": member, "dex": "classes.dex"})
    return index


def test_the_path_stops_at_the_depth_cut_off_and_says_so():
    methods = {
        ("LA;", "run", "V"): {"calls": [("LB;", "run", "V")], "fields": [], "types": []},
        ("LB;", "run", "V"): {"calls": [("LC;", "run", "V")], "fields": [], "types": []},
        ("LC;", "run", "V"): {"calls": [("Ljava/lang/Runtime;", "exec", "V")],
                               "fields": [], "types": []},
    }
    index = _index(methods)
    shallow = dex_references.paths_from(index, "LA;", max_depth=1)
    assert shallow["sinks"] == []
    assert shallow["frontier_not_followed"] >= 1
    deep = dex_references.paths_from(index, "LA;", max_depth=3)
    assert [sink["family"] for sink in deep["sinks"]] == ["process_execution"]
    assert deep["sinks"][0]["depth"] == 3


def test_a_reflective_call_is_a_family_and_a_boundary_not_an_absence():
    methods = {("LA;", "run", "V"): {"calls": [("Ljava/lang/Class;", "forName", "Ljava/lang/Class;")],
                                     "fields": [], "types": []}}
    walk = dex_references.paths_from(_index(methods), "LA;")
    assert [sink["family"] for sink in walk["sinks"]] == ["reflection"]
    report = dex_references.analyse_apk(SAMPLE)
    assert "reflection" in report["limits"]["reflective_boundary"]
    assert "not followed" in report["limits"]["reflective_boundary"]


def test_the_limits_block_names_every_way_this_reading_stops():
    report = dex_references.analyse_apk(SAMPLE)
    limits = report["limits"]
    for key in ("cross_reference_is_not_a_call", "virtual_dispatch",
                "reflective_boundary", "native_and_codeless", "depth", "dex_coverage",
                "manifest", "supplied_traces"):
        assert limits.get(key), key
    assert "may never run" in limits["cross_reference_is_not_a_call"]
    assert "supplied hook trace" in limits["supplied_traces"]
