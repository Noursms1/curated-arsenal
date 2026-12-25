"""Generate the family table in docs/TOOL-MATRIX.md from the rows it summarises.

The table was typed, and on 26 December it had drifted from the rows beneath it:
22 families summing to 81 tools against 94 rows over 24 families, with
`code_analysis` and `web_surface` missing and `tls_crypto` reading 5 against 4.
The document's own status counts were exact, so the defect was invisible to
anyone who did not add the family column up.

The family is a control family - a control is built per family, not per tool -
and the registry's `function_group` is a different taxonomy. This script reads
both: the live tools and their `function_group` from `data/tools.json`, each
tool's family from `data/tool_families.json`, and each row's status, control,
measured and read cells from the document's own detail table. It writes the
family table between two markers, so the arithmetic is computed rather than
typed.

`--init` writes `data/tool_families.json` from the rows as they stand, and is how
the mapping was created. Running it after a tool moves family or function_group
is a deliberate act: the test fails until the data says where the tool went.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REGISTRY = ROOT / "data" / "tools.json"
FAMILIES = ROOT / "data" / "tool_families.json"
DOC = ROOT / "docs" / "TOOL-MATRIX.md"

BEGIN = "<!-- families:begin -->"
END = "<!-- families:end -->"

ROW_START = "## Every tool"
ROW_END = "## Counts"


def detail_rows(text: str) -> list[dict]:
    lines = text.splitlines()
    start = lines.index(ROW_START)
    end = lines.index(ROW_END)
    rows = []
    for line in lines[start:end]:
        if not line.startswith("|") or re.match(r"^\|\s*-", line):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if cells[0].lower() == "tool":
            continue
        rows.append({
            "tool": cells[0].strip("`"),
            "family": cells[1],
            "control": cells[2],
            "measured": cells[3],
            "read": cells[4],
            "status": cells[-1].strip("*"),
        })
    return rows


def live_tools() -> dict[str, dict]:
    tools = json.loads(REGISTRY.read_text(encoding="utf-8"))["tools"]
    return {t["id"]: t for t in tools if t.get("deprecated") is not True}


def load_families() -> dict:
    return json.loads(FAMILIES.read_text(encoding="utf-8"))


def build_families(rows: list[dict], tools: dict[str, dict]) -> dict:
    """The mapping as it stands in the rows: tool -> family, family -> groups."""
    by_tool = {row["tool"]: row["family"] for row in rows}
    groups: dict[str, list[str]] = {}
    for tool, family in by_tool.items():
        group = tools[tool].get("function_group")
        groups.setdefault(family, [])
        if group and group not in groups[family]:
            groups[family].append(group)
    return {
        "version": 1,
        "what_this_is": (
            "The control family each live tool belongs to, and the registry function_groups "
            "each family draws from. The family is a control family - one control is built per "
            "family - and function_group is the registry's taxonomy; they are not the same list, "
            "which is why this mapping is data rather than a rename."
        ),
        "tools": dict(sorted(by_tool.items())),
        "families": {
            family: {"function_groups": sorted(groups[family])}
            for family in sorted(groups)
        },
    }


def measured(row: dict) -> bool:
    """The row carries a result, not a dash and not a refusal.

    A `not_checked` cell is the tool saying the check did not run, which is the
    opposite of a measurement: counting it as one would let a family look measured
    while every one of its controls refused.
    """
    text = row["measured"].strip().lower()
    if not text or text in {"-", "none", "no control yet", "not measured"}:
        return False
    return not text.startswith("`not_checked`")


def read(row: dict) -> bool:
    """The reading was done: the cell starts with `read`, and `not read yet` does not."""
    text = row["read"].strip().lower()
    return text.startswith("read")


def summary(rows: list[dict], families: dict) -> list[dict]:
    order: list[str] = []
    tally: dict[str, dict] = {}
    for row in rows:
        family = families["tools"].get(row["tool"])
        if family is None:
            raise SystemExit("tool %r has no family in data/tool_families.json" % row["tool"])
        if family != row["family"]:
            raise SystemExit(
                "tool %r is family %r in the document and %r in the data"
                % (row["tool"], row["family"], family)
            )
        if family not in tally:
            tally[family] = {"tools": 0, "green": 0, "measured": 0, "read": 0}
            order.append(family)
        entry = tally[family]
        entry["tools"] += 1
        entry["green"] += row["status"] == "green"
        entry["measured"] += measured(row)
        entry["read"] += read(row)
    return [dict(family=family, **tally[family]) for family in order]


def render(rows: list[dict] | None = None, families: dict | None = None) -> str:
    text = DOC.read_text(encoding="utf-8")
    rows = detail_rows(text) if rows is None else rows
    families = load_families() if families is None else families
    table = summary(rows, families)
    lines = [
        BEGIN,
        "",
        "| family | tools | green | measured | read |",
        "| --- | --- | --- | --- | --- |",
    ]
    for entry in sorted(table, key=lambda e: (-e["tools"], e["family"])):
        lines.append(
            "| %s | %d | %d | %d | %d |"
            % (entry["family"], entry["tools"], entry["green"], entry["measured"], entry["read"])
        )
    lines += [
        "| **total** | **%d** | **%d** | **%d** | **%d** |"
        % (
            sum(e["tools"] for e in table),
            sum(e["green"] for e in table),
            sum(e["measured"] for e in table),
            sum(e["read"] for e in table),
        ),
        "",
        "%d families over %d live tools, generated from the rows below and"
        % (len(table), sum(e["tools"] for e in table)),
        "`data/tool_families.json` by `scripts/tool_matrix.py`.",
        "",
        END,
    ]
    return "\n".join(lines)


def current_block(text: str) -> str:
    if BEGIN not in text or END not in text:
        raise SystemExit("docs/TOOL-MATRIX.md has no %s ... %s block" % (BEGIN, END))
    start = text.index(BEGIN)
    end = text.index(END, start) + len(END)
    return text[start:end]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--init", action="store_true", help="write data/tool_families.json from the rows")
    parser.add_argument("--write", action="store_true", help="rewrite the family block in the document")
    args = parser.parse_args(argv)

    text = DOC.read_text(encoding="utf-8")
    rows = detail_rows(text)
    tools = live_tools()

    if args.init:
        data = build_families(rows, tools)
        FAMILIES.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")
        print("wrote data/tool_families.json: %d tools, %d families" % (len(data["tools"]), len(data["families"])))
        return 0

    families = load_families()
    rendered = render(rows, families)

    if args.write:
        if rendered == current_block(text):
            print("docs/TOOL-MATRIX.md already carries the generated family table")
            return 0
        start = text.index(BEGIN)
        end = text.index(END, start) + len(END)
        DOC.write_text(text[:start] + rendered + text[end:], encoding="utf-8")
        print("wrote the family block in docs/TOOL-MATRIX.md")
        return 0

    if rendered != current_block(text):
        print("docs/TOOL-MATRIX.md's family block is not what the rows produce", file=sys.stderr)
        return 1
    print("docs/TOOL-MATRIX.md's family block matches the rows")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
