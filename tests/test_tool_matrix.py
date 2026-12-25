"""The tool matrix's family table is computed from the rows it summarises.

The table was typed, and on 26 December it had drifted: 22 families summing to
81 tools against 94 rows over 24 families, with code_analysis and web_surface
missing and tls_crypto reading 5 against 4. The document's status counts were
exact, so only someone adding the family column up would notice.

What is asserted here:

1. the block between the markers is what `scripts/tool_matrix.py` renders from
   the detail rows and `data/tool_families.json`;
2. every live tool in the registry has a family, and the document's family for
   that tool is the one the data names;
3. each family's declared `function_groups` are exactly the groups its tools
   actually carry - so a tool moving family or group fails until the data says so;
4. the table's totals are the document's own: 94 tools and 78 green, the same
   numbers the Counts table states;
5. every `function_group` in the registry is reached by at least one family, so
   the mapping is not silently partial.
"""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DOC = ROOT / "docs" / "TOOL-MATRIX.md"


def _generator():
    spec = importlib.util.spec_from_file_location("tool_matrix", ROOT / "scripts" / "tool_matrix.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rows(block: str) -> list[list[str]]:
    rows = []
    for line in block.splitlines():
        line = line.strip()
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if all(set(cell) <= set("- ") for cell in cells):
            continue
        rows.append(cells)
    return rows[1:]


def test_the_block_is_what_the_generator_renders():
    generator = _generator()
    text = DOC.read_text(encoding="utf-8")
    assert generator.current_block(text) == generator.render(), (
        "docs/TOOL-MATRIX.md's family block is not what the rows produce; "
        "run `python scripts/tool_matrix.py --write`"
    )


def test_every_live_tool_has_the_family_the_data_names():
    generator = _generator()
    tools = generator.live_tools()
    families = json.loads((ROOT / "data" / "tool_families.json").read_text(encoding="utf-8"))
    rows = generator.detail_rows(DOC.read_text(encoding="utf-8"))

    assert set(families["tools"]) == set(tools), (
        "the family data and the registry disagree about which tools are live"
    )
    for row in rows:
        assert families["tools"][row["tool"]] == row["family"], (
            "%s is family %r in the document and %r in the data"
            % (row["tool"], row["family"], families["tools"][row["tool"]])
        )


def test_each_family_declares_the_groups_its_tools_carry():
    generator = _generator()
    tools = generator.live_tools()
    families = json.loads((ROOT / "data" / "tool_families.json").read_text(encoding="utf-8"))

    actual: dict[str, set[str]] = {}
    for tool, family in families["tools"].items():
        group = tools[tool].get("function_group")
        actual.setdefault(family, set())
        if group:
            actual[family].add(group)
    for family, entry in families["families"].items():
        assert set(entry["function_groups"]) == actual.get(family, set()), (
            "family %r declares %s and its tools carry %s"
            % (family, sorted(entry["function_groups"]), sorted(actual.get(family, set())))
        )


def test_the_totals_are_the_documents_own_numbers():
    rows = _rows(_generator().current_block(DOC.read_text(encoding="utf-8")))
    totals = [cell.strip("*") for cell in rows[-1]]
    assert totals[0] == "total"
    assert int(totals[1]) == len(_generator().live_tools()), "the family table does not add up to the live tools"
    counts = DOC.read_text(encoding="utf-8").split("## Counts", 1)[1]
    green = re.search(r"\|\s*green\s*\|\s*(\d+)\s*\|", counts)
    assert green, "the Counts table no longer states a green total"
    assert int(totals[2]) == int(green.group(1)), (
        "the family table says %s green and the Counts table says %s" % (totals[2], green.group(1))
    )


def test_every_function_group_is_reached_by_a_family():
    generator = _generator()
    tools = generator.live_tools()
    families = json.loads((ROOT / "data" / "tool_families.json").read_text(encoding="utf-8"))
    declared = {group for entry in families["families"].values() for group in entry["function_groups"]}
    registry_groups = {tool.get("function_group") for tool in tools.values() if tool.get("function_group")}
    missing = sorted(registry_groups - declared)
    assert not missing, "these function_groups are in no family: %s" % missing
