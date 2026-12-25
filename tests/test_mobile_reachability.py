# -*- coding: utf-8 -*-
"""The reachability tool, checked against a fixture whose answer is written down here.

The expected numbers are in this file, not taken from the tool's output, and they
come from counting the fixture's own manifest, config and bundle by hand:

  declared data entries   6   two on .Main, one each on .Share, .Hidden, .Guarded, .NoHost
  declared (host, path)   5   .NoHost carries a scheme and no host, so it is not a pair
  hosts                   4   a, b, c, d
  native paths            3   a/one, a/config-only, b/four
  carriers                2   a/one and b/four, in both places
  manifest only           3   a/two, c/five, d/six
  config only             1   a/config-only
  JS extractor calls      2   getStateFromPath twice; extractPathFromURL is never called
  reachable components    3   .Main, .Share, .NoHost (.Hidden is not exported, .Guarded is guarded)

A tool that reported only the intersection, or that counted an extractor's
presence as a call, would still pass a looser test; these numbers make both of
those failures visible.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))

import mobile_reachability_fixtures as fixtures  # noqa: E402

TOOL = os.path.join(BASE_DIR, "data", "scripts", "mobile_reachability.py")


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    apk = fixtures.build(tmp_path_factory.mktemp("reach") / "reach-fixture.apk")
    completed = subprocess.run([sys.executable, TOOL, apk, "--json"],
                               capture_output=True, text=True, timeout=120)
    assert completed.returncode == 0, completed.stderr
    return json.loads(completed.stdout)


def test_counts_are_the_ones_written_down(report):
    counts = report["results"]["counts"]
    assert counts["declared_entries"] == 6
    assert counts["declared_paths"] == 5
    assert counts["hosts"] == 4
    assert counts["native_paths"] == 3
    assert counts["carriers"] == 2
    assert counts["manifest_only"] == 3
    assert counts["config_only"] == 1
    assert counts["js_call_sites"] == 2
    assert counts["reachable_components"] == 3


def test_the_intersection_is_smaller_than_the_declared_set(report):
    counts = report["results"]["counts"]
    assert counts["carriers"] < counts["declared_paths"]
    assert sorted(item["uri"] for item in report["results"]["carriers"]) == [
        "https://a.example.com/one", "https://b.example.com/four"]
    assert sorted(item["uri"] for item in report["results"]["manifest_only"]) == [
        "https://a.example.com/two", "https://c.example.com/five", "https://d.example.com/six"]
    # the config carries no scheme, so a config-only uri has none either
    assert [item["uri"] for item in report["results"]["config_only"]] == [
        "a.example.com/config-only"]


def test_every_entry_carries_its_source(report):
    for group in ("carriers", "manifest_only", "config_only"):
        for item in report["results"][group]:
            sources = [value for key, value in item.items() if key.endswith("source")]
            assert sources, item
            for source in sources:
                assert source["file"]
                assert source["position"]
    for entry in report["results"]["entries"]:
        assert entry["source"]["file"] == "AndroidManifest.xml"
        assert "/data[" in entry["source"]["position"]


def test_an_extractor_present_but_never_called_is_named(report):
    assert [item["extractor"] for item in report["results"]["extractors_present_never_called"]] == [
        "extractPathFromURL"]
    assert report["results"]["extractors"]["getStateFromPath"]["count"] == 2


def test_a_data_entry_without_a_host_is_counted_but_is_not_a_pair(report):
    no_host = [entry for entry in report["results"]["entries"]
               if entry["component"].endswith("NoHost")]
    assert len(no_host) == 1
    assert not no_host[0]["host"]
    assert report["results"]["counts"]["declared_entries"] == report["results"]["counts"]["declared_paths"] + 1


def test_the_report_says_what_it_did_not_do(report):
    assert report["tool"] == "mobile_reachability"
    assert report["requests_sent"] == 0
    assert report["files_examined"] >= 1
