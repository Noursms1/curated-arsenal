# -*- coding: utf-8 -*-
"""Registry integrity: ids, files, reviews, deprecation links, groups."""
from __future__ import annotations

import os

import pytest

from engine.registry import Registry, RegistryError, integrity_report


def test_every_registered_tool_has_a_script(registry):
    report = integrity_report(registry)
    assert report["problems"] == []
    assert report["missing_script"] == []
    assert report["registered_without_script"] == []


def test_every_script_on_disk_is_registered(registry):
    report = integrity_report(registry)
    assert report["unregistered_scripts"] == []


def test_ids_are_unique(registry):
    ids = [tool["id"] for tool in registry.tools]
    assert len(ids) == len(set(ids))


def test_every_tool_has_a_function_group(registry):
    for tool in registry.tools:
        assert tool.get("function_group"), tool["id"]


def test_deprecated_tools_point_at_a_live_canonical_tool(registry):
    ids = {tool["id"] for tool in registry.tools}
    deprecated = [tool for tool in registry.tools if tool.get("deprecated")]
    assert deprecated, "expected the merge to have deprecated something"
    for tool in deprecated:
        assert tool["replaced_by"] in ids
        assert tool["replaced_by"] != tool["id"]
        assert tool["merge_status"] == "deprecated"
        assert not registry.get(tool["replaced_by"]).get("deprecated")


def test_merge_status_is_one_of_the_three_values(registry):
    for tool in registry.tools:
        assert tool["merge_status"] in ("canonical", "deprecated", "merge_candidate")


def test_resolve_follows_an_alias(registry):
    tool, aliased_from = registry.resolve("cidr_subnet_calc")
    assert tool["id"] == "cidr_subnet_calculator"
    assert aliased_from == "cidr_subnet_calc"


def test_resolve_returns_the_tool_unchanged_when_not_deprecated(registry):
    tool, aliased_from = registry.resolve("crtsh")
    assert tool["id"] == "crtsh"
    assert aliased_from is None


def test_resolve_unknown_id(registry):
    assert registry.resolve("nope") == (None, None)


def test_no_deprecation_cycle(registry):
    for tool in registry.tools:
        seen = set()
        current = tool
        while current.get("deprecated"):
            assert current["id"] not in seen, "cycle at %s" % current["id"]
            seen.add(current["id"])
            current = registry.get(current["replaced_by"])
            if current is None:
                break


def test_every_tool_has_a_version(registry):
    for tool in registry.tools:
        assert registry.version_of(tool)


def test_declared_version_wins(registry):
    tool = registry.get("crtsh")
    assert registry.version_of(tool) == "1.0.0"


def test_script_path_refuses_traversal(registry):
    with pytest.raises(RegistryError):
        registry.script_path({"id": "evil", "file_path": "data/../app.py"})


def test_public_tools_hides_deprecated_by_default(registry):
    public_ids = {tool["id"] for tool in registry.public_tools()}
    all_ids = {tool["id"] for tool in registry.tools}
    assert public_ids < all_ids
    assert "cidr_subnet_calc" not in public_ids


def test_groups_cover_every_tool(registry):
    grouped = sum(len(tools) for tools in registry.groups().values())
    assert grouped == len(registry.tools)
    assert len(registry.groups()) >= 10


def test_stats_are_consistent(registry):
    stats = registry.stats()
    assert stats["tool_count"] == len(registry.tools)
    assert stats["canonical_count"] + stats["deprecated_count"] == stats["tool_count"]
