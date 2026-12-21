# -*- coding: utf-8 -*-
"""After consolidation: every retired id still resolves, and the catalogue agrees.

The catalogue went from 150 ids where 93 were duplicates-in-waiting to one
canonical tool per job with the retired ids kept as aliases. These tests hold the
two promises that makes: nothing that referenced an old id breaks, and the
registry, the suggestion panel and the tool pages all agree on which id runs.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine.registry import Registry, RegistryError, integrity_report

ROOT = Path(__file__).resolve().parents[1]
TOOLS = json.loads((ROOT / "data" / "tools.json").read_text(encoding="utf-8"))["tools"]
BY_ID = {tool["id"]: tool for tool in TOOLS}
DEPRECATED = [tool for tool in TOOLS if tool.get("deprecated")]
CANONICAL = [tool for tool in TOOLS if not tool.get("deprecated")]


@pytest.fixture()
def registry():
    return Registry(str(ROOT / "data"))


# ------------------------------------------------------------------ the counts
# The size of the catalogue is counted from the rows, never written down here.
# A number in a shared test is a collision queued for the next agent that adds a
# tool, and it fails a test that has nothing to do with their work. What is
# asserted below is the invariants a count cannot catch: an id is never deleted,
# no id is listed twice, a tool is in exactly one group, and the stats the
# registry reports are the rows rather than a counter kept beside them.
CONSOLIDATED_SIZE = 150  # the size the consolidation finished at; a floor, not a target


def test_the_catalogue_is_one_canonical_tool_per_job():
    assert len(TOOLS) >= CONSOLIDATED_SIZE, "an id is never deleted, so the catalogue only grows"
    ids = [tool["id"] for tool in TOOLS]
    assert len(set(ids)) == len(ids), "an id is listed twice: %s" % (
        sorted({i for i in ids if ids.count(i) > 1}),)
    assert CANONICAL and DEPRECATED, "a catalogue with nothing in one state is not a catalogue"
    assert not [tool for tool in TOOLS if tool.get("merge_status") == "merge_candidate"]
    for tool in TOOLS:
        assert tool["merge_status"] in ("canonical", "deprecated"), tool["id"]
        assert bool(tool.get("deprecated")) == (tool["merge_status"] == "deprecated"), tool["id"]


def test_every_group_still_has_a_tool_that_runs():
    groups = {}
    for tool in CANONICAL:
        groups.setdefault(tool["function_group"], []).append(tool["id"])
    assert groups
    for group, ids in groups.items():
        assert ids, group
    # One group per tool is a property of the field, not of a list: the check that
    # can fail is a canonical tool with no group at all.
    assert not [tool["id"] for tool in CANONICAL if not tool.get("function_group")]


# ------------------------------------------------------- every alias resolves
@pytest.mark.parametrize("tool_id", [tool["id"] for tool in DEPRECATED])
def test_a_retired_id_resolves_to_the_tool_that_runs(registry, tool_id):
    tool, aliased_from = registry.resolve(tool_id)
    assert tool is not None
    assert tool.get("deprecated") is False
    assert aliased_from == tool_id


def test_no_alias_points_at_another_alias(registry):
    """A saved link takes one hop, not two."""
    for tool in DEPRECATED:
        target = BY_ID[tool["replaced_by"]]
        assert not target.get("deprecated"), tool["id"]


def test_a_retired_id_keeps_its_own_record(registry):
    """The id still names something: the old record is kept, marked retired."""
    tool = registry.get("dns_records")
    assert tool is not None
    assert tool["deprecated"] is True
    assert tool["replaced_by"] == "dns_records_enumerator_a_aaaa_mx_txt_ns"
    assert tool["merge_status"] == "deprecated"
    # the canonical tool it points at is a different record, and it is live
    canonical = registry.get(tool["replaced_by"])
    assert canonical["id"] != tool["id"]
    assert canonical["deprecated"] is False


def test_an_unknown_id_still_resolves_to_nothing(registry):
    tool, aliased_from = registry.resolve("no_such_tool")
    assert tool is None and aliased_from is None


# ---------------------------------------------------- the registry is coherent
def test_the_registry_matches_the_files_on_disk(registry):
    report = integrity_report(registry)
    assert report["problems"] == []
    assert report["missing_script"] == []
    assert report["unregistered_scripts"] == []
    assert report["registered_without_script"] == []


def test_every_record_carries_the_fields_the_catalogue_promises():
    for tool in TOOLS:
        assert tool["function_group"]
        assert tool["merge_status"] in ("canonical", "deprecated")
        assert isinstance(tool.get("deprecated"), bool)
        if tool["deprecated"]:
            assert tool["replaced_by"] in BY_ID
        else:
            assert tool.get("replaced_by") in (None, "")


def test_the_stats_add_up(registry):
    """The numbers the registry reports are the rows, not a counter beside them."""
    stats = registry.stats()
    assert stats["tool_count"] == len(TOOLS)
    assert stats["canonical_count"] == len(CANONICAL)
    assert stats["deprecated_count"] == len(DEPRECATED)
    assert stats["canonical_count"] + stats["deprecated_count"] == stats["tool_count"]


# ------------------------------------------------ the surfaces use the canonical
def test_the_listing_offers_only_tools_that_run(registry):
    public = {tool["id"] for tool in registry.public_tools()}
    assert public == {tool["id"] for tool in CANONICAL}
    assert "dns_records" not in public


def test_the_suggestion_panel_never_offers_a_retired_id(registry):
    from engine import scan_planner

    tools = registry.public_tools()
    for target in ("example.test", "https://example.test/app?id=1", "192.0.2.10"):
        plan = scan_planner.suggest_tools(target, tools, [])
        for candidate in plan["candidates"]:
            assert candidate["tool"].get("deprecated") is not True
            assert candidate["tool"]["id"] in {tool["id"] for tool in CANONICAL}


def test_the_tool_page_explains_a_retired_id(client):
    page = client.get("/tool/dns_records")
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert "This id was retired." in body
    assert "dns_records_enumerator_a_aaaa_mx_txt_ns" in body
    # the canonical tool's own page carries no such note
    live = client.get("/tool/dns_records_enumerator_a_aaaa_mx_txt_ns").get_data(as_text=True)
    assert "This id was retired." not in live


def test_a_retired_id_still_runs_the_canonical_tool(client, auth, monkeypatch):
    """A saved link or a bookmark keeps working, and the record says so."""
    from app import runner

    captured = {}

    def fake_run(script_path, args=None, **kwargs):
        captured["path"] = script_path
        return {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/run_tool/dns_records", json={"args": ["--self-test"]}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    payload = response.get_json()["result"]
    assert payload["aliased_from"] == "dns_records"
    assert payload["tool_id"] == "dns_records_enumerator_a_aaaa_mx_txt_ns"
    assert captured["path"].endswith("dns_records_enumerator_a_aaaa_mx_txt_ns.py")
