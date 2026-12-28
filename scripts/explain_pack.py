#!/usr/bin/env python3
"""Render a proof pack as one portable file, and check the committed one still matches.

The file this writes is the pack a customer can send to their client or attach to a
program report: one HTML file, no external stylesheet, script, image or font, the
answer first, a panel per claim, every connection carrying a citation that resolves
to a numbered source, the weakest link drawn as a node, the coverage block, and the
pack's own refusals.

    python3 scripts/explain_pack.py --pack cases/proof-pack-sample/out/proof-pack.json
    python3 scripts/explain_pack.py --pack <pack.json> --out <file.html>
    python3 scripts/explain_pack.py --pack <pack.json> --check   # compare, write nothing

Exit codes: 0 wrote or matched, 1 the pack was refused or the file on disk differs.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import explainer  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(explainer.main())
