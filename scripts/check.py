#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""One command that runs what CI runs, in order, and stops at the first failure.

Why this exists: "I ran the tests" was true twice tonight while a gate that CI
runs had never been run at all - the seal check, and then the whole suite. A
claim needs one command behind it, not a memory of several.

    python3 scripts/check.py            every gate, then the suite in chunks
    python3 scripts/check.py --gates    the two fast gates only
    python3 scripts/check.py --chunk 3/6

The gates come first because they fail fastest and say the most: a tool script
edited without re-sealing, or a route inventory that no longer matches the code.
The suite is split into chunks so a single invocation finishes inside a time
limit; each chunk is a slice of the same sorted file list, and the command stops
at the first failure so a red chunk is not buried under five green ones.
"""
from __future__ import annotations

import glob
import os
import subprocess
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHUNKS = 6


def _files():
    return sorted(glob.glob(os.path.join(BASE, "tests", "test_*.py")))


def _run(argv, label):
    print("== %s" % label, flush=True)
    code = subprocess.call(argv, cwd=BASE)
    if code:
        print("FAILED: %s (exit %d)" % (label, code), flush=True)
        return code
    print("ok: %s" % label, flush=True)
    return 0


def gates():
    # Every generated document here has a script that renders it and a test that
    # compares the two. Each script with no --write is that check, and they belong
    # here rather than only in the suite: a route added without regenerating
    # docs/API.md is the same class of defect as a tool script edited without
    # re-sealing, and it fails fastest right here.
    for argv, label in (
        ([sys.executable, "scripts/seal_tool_hashes.py", "--check"],
         "seal check: every record matches the script on disk"),
        ([sys.executable, "scripts/route_scope.py", "--check"],
         "route scope: the inventory matches the code"),
        ([sys.executable, "scripts/api_routes.py"],
         "docs/API.md: the route table is the routes app.py registers"),
        ([sys.executable, "scripts/invariants_doc.py"],
         "docs/INVARIANTS.md: the invariants are the ones the code enforces"),
        ([sys.executable, "scripts/readme_sample_table.py"],
         "README: the sample table is what the samples say"),
        ([sys.executable, "scripts/tally.py"],
         "docs/TALLY.md: the counts add up"),
        ([sys.executable, "scripts/tool_matrix.py"],
         "docs/TOOL-MATRIX.md: the matrix is the registry"),
    ):
        code = _run(argv, label)
        if code:
            return code
    return 0


def chunk(index, total):
    files = _files()
    size = (len(files) + total - 1) // total
    part = files[(index - 1) * size:index * size]
    if not part:
        return 0
    return _run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                 "--tb=short"] + part,
                "suite chunk %d/%d: %d file(s)" % (index, total, len(part)))


def main(argv):
    if "--gates" in argv:
        return gates()
    if "--chunk" in argv:
        spec = argv[argv.index("--chunk") + 1]
        index, total = (int(x) for x in spec.split("/"))
        return chunk(index, total)
    code = gates()
    if code:
        return code
    for index in range(1, CHUNKS + 1):
        code = chunk(index, CHUNKS)
        if code:
            return code
    print("every gate and the whole suite passed", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
