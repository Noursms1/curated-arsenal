#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Seal every tool record with the sha256 of the script it points at.

What this is for
----------------
`data/tools.json` says which script a tool is. Nothing in the file said which
*bytes* of that script were reviewed, so a script could be edited after its
review and the registry would still serve it as reviewed: the file exists, the
review file exists, and no test could tell the difference.

This writes `code_sha256` into every record - the sha256 of the script exactly as
it sits in `data/scripts/` - and `tests/test_admission.py` refuses a record whose
hash does not match the file. The registry then proves the script that was
reviewed is the script that runs.

When to run it
--------------
    --write   after an intentional edit to a tool script, and after the edit has
              been reviewed. The diff of `data/tools.json` is the list of scripts
              whose reviewed bytes changed.
    --check   what CI runs: exit 1 and name every record whose hash is missing or
              stale, without touching the file.

The write is line-based on purpose: it adds one `"code_sha256"` line per record
in the file's own alphabetical order, so the diff of a re-seal is the hash lines
and nothing else.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from engine.registry import Registry  # noqa: E402

TOOLS_JSON = os.path.join(BASE_DIR, "data", "tools.json")
FIELD = "code_sha256"


def script_digest(registry, tool):
    path = registry.script_path(tool)
    with open(path, "rb") as handle:
        return hashlib.sha256(handle.read()).hexdigest()


def digests(registry):
    return {tool["id"]: script_digest(registry, tool) for tool in registry.tools}


def problems(registry, expected):
    out = []
    for tool in registry.tools:
        recorded = tool.get(FIELD)
        actual = expected[tool["id"]]
        if not recorded:
            out.append("%s: no %s in the record" % (tool["id"], FIELD))
        elif recorded != actual:
            out.append("%s: the record says %s, the file hashes to %s"
                       % (tool["id"], recorded[:12], actual[:12]))
    return out


def rewrite(raw, expected):
    """Insert or replace one `code_sha256` line per record, keeping the layout."""
    lines = raw.split("\n")
    out = []
    block = []
    sealed = 0

    def flush(block):
        nonlocal sealed
        if not block:
            return []
        text = "\n".join(block)
        body = text.rstrip()
        trailing = "," if body.endswith(",") else ""
        if trailing:
            body = body[:-1]
        try:
            record = json.loads(body)
        except ValueError:
            return block
        tool_id = record.get("id")
        if tool_id not in expected:
            return block
        value = expected[tool_id]
        new_line = '      "%s": "%s",' % (FIELD, value)
        replaced = False
        for index, line in enumerate(block):
            if line.strip().startswith('"%s"' % FIELD):
                block[index] = new_line
                replaced = True
                break
        if not replaced:
            anchor = None
            for index, line in enumerate(block):
                if line.strip().startswith('"category"'):
                    anchor = index
                    break
            if anchor is None:
                anchor = 0
            block.insert(anchor + 1, new_line)
        sealed += 1
        return block

    inside = False
    for line in lines:
        if line == "    {":
            inside = True
            block = [line]
            continue
        if inside:
            block.append(line)
            if line in ("    },", "    }"):
                out.extend(flush(block))
                block = []
                inside = False
            continue
        out.append(line)
    return "\n".join(out), sealed


def main():
    parser = argparse.ArgumentParser(description="Seal tool records with their script hash.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--write", action="store_true", help="recompute and write every hash")
    group.add_argument("--check", action="store_true", help="fail when a hash is missing or stale")
    args = parser.parse_args()

    registry = Registry(os.path.join(BASE_DIR, "data"))
    expected = digests(registry)

    if args.check:
        found = problems(registry, expected)
        for line in found:
            print(line)
        if found:
            print("\n%d record(s) do not match the script on disk." % len(found))
            return 1
        print("every record matches its script (%d tools)." % len(expected))
        return 0

    with open(TOOLS_JSON, "r", encoding="utf-8") as handle:
        raw = handle.read()
    sealed_raw, sealed = rewrite(raw, expected)
    with open(TOOLS_JSON, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(sealed_raw)

    registry = Registry(os.path.join(BASE_DIR, "data"))
    registry.reload()
    remaining = problems(registry, digests(registry))
    if remaining:
        for line in remaining:
            print(line)
        return 1
    print("sealed %d record(s); every hash matches the script on disk." % sealed)
    return 0


if __name__ == "__main__":
    sys.exit(main())
