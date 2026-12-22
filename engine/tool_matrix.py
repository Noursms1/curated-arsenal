# -*- coding: utf-8 -*-
"""What `docs/TOOL-MATRIX.md` says about each tool, read from the table itself.

The matrix is the only status source: a tool's status is the word its row ends with,
not something a second file remembers. Two readers need the same answer - the
benchmark decides which controls it schedules from this table, and the run plan says
which of those a run will execute - so the parser lives here rather than inside the
script that happened to need it first. A second copy would be a second answer, and on
2026-12-22 the two disagreed: a fixture was in `engine/controls.py`, absent from the
matrix, and therefore absent from every number the report printed.
"""
from __future__ import annotations

import os
from typing import Dict, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MATRIX = os.path.join(ROOT, "docs", "TOOL-MATRIX.md")

# The statuses a row may end with. Anything else is "?" and is treated as unmeasured,
# because a status this module does not know is not a green one.
STATUSES = ("green", "no proof", "works, no finding", "broken", "unmeasured",
            "cannot_determine")


def rows(path: Optional[str] = None) -> Dict[str, str]:
    """Tool id -> the status the matrix gives it. The matrix is the only status source."""
    rows_: Dict[str, str] = {}
    with open(path or MATRIX, encoding="utf-8") as handle:
        for line in handle:
            if not line.startswith("| `"):
                continue
            cells = [c.strip() for c in line.strip().strip("|").split("|")]
            tool = cells[0].strip("` ")
            status = None
            for cell in reversed(cells):
                cleaned = cell.replace("*", "").strip()
                if cleaned in STATUSES:
                    status = cleaned
                    break
            rows_[tool] = status or "?"
    return rows_
