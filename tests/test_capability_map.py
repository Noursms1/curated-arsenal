# -*- coding: utf-8 -*-
"""The capability map's snapshot must agree with the rows it was generated from.

docs/capability-map.json is written by the page generator in the separate Files
project (scripts/generate-registry.py). This test is the lock: it fails when the
registry, the fixture set or the class library moves and the snapshot does not, so a
page that states counts cannot drift the way docs/TARGET-TYPES.md did when it kept
telling people mobile had 46 programs and 0 tools after the APK readers landed.

It does not check the page's prose. It checks every number the page takes from the
repository: the id counts, the live and retired id lists, the functional groups, the
skills, the classes and the fixture counts.
"""

import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SNAPSHOT = os.path.join(ROOT, "docs", "capability-map.json")
TOOLS = os.path.join(ROOT, "data", "tools.json")
CLASS_LIBRARY = os.path.join(ROOT, "engine", "class_library.py")
SKILLS = os.path.join(ROOT, "skills", "re")


def snapshot():
    assert os.path.isfile(SNAPSHOT), (
        "docs/capability-map.json is missing: run the page generator, then commit the snapshot"
    )
    with open(SNAPSHOT, encoding="utf-8") as handle:
        return json.load(handle)


def tools():
    with open(TOOLS, encoding="utf-8") as handle:
        return json.load(handle)["tools"]


def test_live_ids_match():
    live = sorted(tool["id"] for tool in tools() if not tool.get("deprecated"))
    assert snapshot()["live_ids"] == live, (
        "the capability map names %d live tools and data/tools.json holds %d; "
        "regenerate the page snapshot" % (len(snapshot()["live_ids"]), len(live))
    )


def test_retired_ids_match():
    retired = sorted(tool["id"] for tool in tools() if tool.get("deprecated"))
    assert snapshot()["retired_ids"] == retired, (
        "the retired aliases changed and the capability map snapshot did not"
    )


def test_counts_match():
    rows = tools()
    live = [tool for tool in rows if not tool.get("deprecated")]
    registry = snapshot()["registry"]
    assert registry["ids"] == len(rows), "registry id count is stale"
    assert registry["live"] == len(live), "live tool count is stale"
    assert registry["retired"] == len(rows) - len(live), "retired alias count is stale"
    assert registry["groups"] == len({tool.get("function_group") for tool in live}), (
        "the functional group count is stale"
    )


def test_skill_count_matches():
    count = sum(
        1 for name in os.listdir(SKILLS)
        if os.path.isfile(os.path.join(SKILLS, name, "SKILL.md"))
    ) if os.path.isdir(SKILLS) else 0
    assert snapshot()["skills"] == count, "the reverse-engineering skill count is stale"


def test_class_count_matches():
    text = open(CLASS_LIBRARY, encoding="utf-8").read()
    assert snapshot()["classes"]["classes"] == text.count('"id": "'), (
        "the class library gained or lost a class and the snapshot did not follow"
    )


def test_fixture_count_matches():
    import sys
    sys.path.insert(0, ROOT)
    from engine import controls  # noqa: PLC0415 - the repository supplies this module

    positives = len(controls.CONTROLS)
    negatives = sum(len(controls.negatives_for(tool)) for tool in controls.CONTROLS)
    fixtures = snapshot()["fixtures"]
    assert fixtures["positives"] == positives, "the positive fixture count is stale"
    assert fixtures["negatives"] == negatives, "the negative fixture count is stale"
    assert fixtures["samples"] == positives + negatives, "the sample total does not close"
