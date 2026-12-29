# -*- coding: utf-8 -*-
"""What `config/tool_output_classes.json` declares, and what it leaves out on purpose.

The file is a decision record, not a lookup table: a tool with a row has had its output
classified, a tool in `unclassified` has had the opposite decision written down, and a tool
in neither is a decision still waiting. The third case is the one that can disappear, so
these tests count all three and check they reconcile.

The numbers come from `engine/tally.py`, the same definitions the generated documents use,
so a test and a document cannot disagree about what `tools_classified` means.
"""
from __future__ import annotations

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import tally  # noqa: E402

DECLARATIONS = os.path.join(ROOT, "config", "tool_output_classes.json")
TOOLS = os.path.join(ROOT, "data", "tools.json")


def declarations():
    with open(DECLARATIONS, encoding="utf-8") as handle:
        return json.load(handle)


def registry_ids():
    with open(TOOLS, encoding="utf-8") as handle:
        payload = json.load(handle)
    tools = payload.get("tools", []) if isinstance(payload, dict) else payload
    return {str(tool.get("id")) for tool in tools}


# --------------------------------------------------------------------------- the block


def test_an_unclassified_tool_is_recorded_with_a_reason_and_no_class():
    block = declarations().get("unclassified") or {}
    assert block, "the block exists; a tool with no class is a decision, not an absence"
    for tool_id, row in block.items():
        assert row.get("output_classes") == [], tool_id
        assert str(row.get("why") or "").strip(), tool_id
        assert str(row.get("action") or "").strip(), tool_id


def test_every_unclassified_id_is_a_registry_record():
    block = declarations().get("unclassified") or {}
    missing = sorted(set(block) - registry_ids())
    assert missing == [], missing


def test_apk_zip_integrity_is_unclassified_and_says_why():
    """The case the decision was made for: structural evidence is not a vulnerability class."""
    row = (declarations().get("unclassified") or {}).get("apk_zip_integrity")
    assert row is not None
    assert row["output_classes"] == []
    assert "not a vulnerability class" in row["why"]
    assert row["action"] == "local_file_read"


def test_no_unclassified_id_also_carries_a_class_row():
    document = declarations()
    both = sorted(set(document.get("unclassified") or {}) & set(document.get("tools") or {}))
    assert both == [], both


# --------------------------------------------------------------------------- the counts


def test_the_class_counts_reconcile():
    table = tally.counts()
    classified = table["tools_classified"]["value"]
    unclassified = table["tools_unclassified"]["value"]
    decided = table["tools_with_a_class_decision"]["value"]
    assert classified + unclassified == decided
    assert unclassified == len(declarations().get("unclassified") or {})


def test_the_files_own_rows_reconcile():
    """Every row in `tools` is either a registry record or one of the manual procedures."""
    table = tally.counts()
    document = declarations()
    rows = len(document.get("tools") or {})
    assert (table["tools_classified"]["value"]
            + table["class_rows_outside_the_registry"]["value"]) == rows


def test_a_live_tool_is_not_an_executable_tool():
    """The two figures are different sets, and the definition says so where a reader meets it."""
    table = tally.counts()
    assert table["live_tools"]["value"] != table["tools_with_a_class_decision"]["value"]
    predicate = table["live_tools"]["predicate"]
    assert "NOT the funnel's `executable` figure" in predicate
    assert "the binary and its version installed" in predicate
