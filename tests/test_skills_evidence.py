# -*- coding: utf-8 -*-
"""The denominator: `problems` is never served without what it was drawn from.

`"problems": []` reads as "nothing is wrong anywhere". What it can honestly mean is
"nothing is wrong in what was checked", and the two are only the same sentence when
the reader is told how much was checked. These tests hold that the payload cannot
say the first without the second, and that the deployment says which tests it read
rather than that none could be read.

The index itself is checked against the tree: a stale index is a failing check, not
a silent drift, which is the same rule the sample pack's build holds.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from engine import skills

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_the_report_always_carries_its_denominator():
    """Every field a reader needs to interpret `problems` is present, and the counts add up."""
    report = skills.report()
    for key in ("total", "verified", "unverifiable", "problems", "reason", "checks"):
        assert key in report, key
    assert report["verified"] + report["unverifiable"] == report["total"]
    assert isinstance(report["reason"], str) and report["reason"].strip()
    assert isinstance(report["problems"], list)


def test_an_empty_problems_list_is_never_served_alone():
    """The route's payload carries the counts and the reason in the same object."""
    client_payload = skills.report()
    assert client_payload["problems"] == []
    # What a reader would need to be misled by an empty list is exactly what is here.
    assert client_payload["total"] > 0
    assert "proving tests were found in it" in client_payload["reason"] or \
           "no evidence index" in client_payload["reason"]


def test_problems_and_the_denominator_arrive_together_when_the_layer_is_broken(tmp_path):
    """A layer with a real fault still carries the counts: the two are not alternatives."""
    deployed = tmp_path / "deployed"
    (deployed / "skills" / "re").mkdir(parents=True)
    (deployed / "data").mkdir()
    (deployed / "data" / "tools.json").write_text('{"tools": []}', encoding="utf-8")
    (deployed / "skills" / "re" / "broken").mkdir()
    (deployed / "skills" / "re" / "broken" / "SKILL.md").write_text(
        "---\nname: broken\n---\n\n# broken\n", encoding="utf-8")

    loaded = skills.load_skills(str(deployed / "skills" / "re"))
    report = skills.report(loaded, str(deployed), index=None)

    assert report["problems"], "a broken layer reported no problems"
    assert report["total"] == len(loaded)
    assert report["verified"] + report["unverifiable"] == report["total"]
    assert report["reason"].strip()


def test_a_deployment_without_an_index_says_so_in_the_reason(tmp_path):
    """No index is a fact, and the reason says it rather than leaving the counts bare."""
    deployed = tmp_path / "deployed"
    (deployed / "skills" / "re").mkdir(parents=True)
    (deployed / "data").mkdir()
    (deployed / "data" / "tools.json").write_text('{"tools": []}', encoding="utf-8")
    loaded = skills.load_skills(str(deployed / "skills" / "re"))
    report = skills.report(loaded, str(deployed), index=None)
    assert report["evidence"] is None
    assert "no evidence index" in report["reason"]
    assert report["verified"] == 0


def test_a_proving_test_the_index_carries_reads_verified_with_its_path_and_hash():
    """The index is what lets the deployment name the test instead of shrugging."""
    report = skills.report()
    assert report["evidence"] is not None
    assert report["verified"] == report["total"], report["reason"]
    for entry in report["checks"]["verified"]:
        assert entry["path"].startswith("tests/"), entry
        assert len(entry["sha256"]) == 64, entry
        assert entry["last_result"] in ("passed", "failed", "skipped", "error",
                                        "not_recorded"), entry


def test_a_proving_test_the_index_does_not_carry_reads_unverifiable_and_says_why():
    index = skills.evidence_index()
    assert index is not None
    emptied = dict(index)
    emptied["files"] = []
    report = skills.report(index=emptied)
    assert report["verified"] == 0
    assert report["unverifiable"] == report["total"]
    for entry in report["checks"]["unverifiable"]:
        assert "not in the evidence index" in entry["why"], entry


def test_the_committed_index_is_what_this_tree_builds():
    """A stale index is a failing check. Same rule as the sample pack's `--check`."""
    result = subprocess.run([sys.executable, os.path.join("scripts", "build_evidence_index.py"),
                             "--check"], cwd=BASE_DIR, capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stdout + result.stderr


def test_a_run_result_is_carried_only_when_a_run_produced_one(tmp_path):
    """Without a JUnit report nothing is claimed about passing, and the reason says so."""
    junit = tmp_path / "report.xml"
    junit.write_text(
        '<?xml version="1.0"?><testsuites><testsuite name="pytest" tests="1">'
        '<testcase classname="tests.test_bundle_extract" '
        'name="test_every_reported_endpoint_is_reachable_by_its_chain" time="0.01"/>'
        '</testsuite></testsuites>', encoding="utf-8")
    out = tmp_path / "index.json"
    subprocess.run([sys.executable, os.path.join("scripts", "build_evidence_index.py"),
                    "--junit", str(junit), "--out", str(out)],
                   cwd=BASE_DIR, capture_output=True, text=True, timeout=120)
    index = json.load(open(out, encoding="utf-8"))
    assert index["results"], "a JUnit report produced no results"
    assert index["results_from"] == "report.xml"

    report = skills.report(index=index)
    entry = [item for item in report["checks"]["verified"]
             if item["check"].startswith("tests/test_bundle_extract.py")][0]
    assert entry["last_result"] == "passed"

    # And with no report, the same check reads not_recorded rather than as a pass.
    plain = skills.report(index=skills.evidence_index())
    entry = [item for item in plain["checks"]["verified"]
             if item["check"].startswith("tests/test_bundle_extract.py")][0]
    assert entry["last_result"] == "not_recorded"
    assert "not_recorded" in plain["reason"]
