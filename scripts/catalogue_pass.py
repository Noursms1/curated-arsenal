#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The catalogue pass: every job the map can route, and what serves it today.

For each capability the map names, this prints the candidate ids in the order the
map prefers them, what each one has (a request count, a control, a proof pair, a
recorded doubt), which one is chosen, and whether the job is runnable. A job with
no implementation worth keeping is listed as unrunnable with its reason rather
than quietly dropped.

Run: python3 scripts/catalogue_pass.py > docs/CATALOGUE_PASS.md
"""
from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import controls  # noqa: E402
from engine.sources import whattotest  # noqa: E402

TOOLS = os.path.join(ROOT, "data", "tools.json")
SCRIPTS = os.path.join(ROOT, "data", "scripts")
REVIEWS = os.path.join(ROOT, "data", "reviews")


def load_tools():
    payload = json.load(open(TOOLS, encoding="utf-8"))
    rows = payload.get("tools", []) if isinstance(payload, dict) else payload
    return {row["id"]: row for row in rows if row.get("id")}


def source_of(tool_id):
    path = os.path.join(SCRIPTS, "%s.py" % tool_id)
    if not os.path.isfile(path):
        return ""
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def doubt_of(tool_id):
    path = os.path.join(REVIEWS, "%s.md" % tool_id)
    if os.path.isfile(path):
        text = open(path, encoding="utf-8", errors="replace").read()
        for line in text.splitlines():
            line = line.strip()
            if "doubt it settles" in line.lower():
                return re.sub(r"^[*#\s]*The doubt it settles:[*\s]*", "", line, flags=re.I)[:200]
    source = source_of(tool_id)
    match = re.search(r'"""(.+?)\n', source, re.S)
    if match:
        return match.group(1).strip().splitlines()[0][:160]
    return ""


def pipeline_keeps_proof_pairs():
    """Whether the validation layer attaches a proof pair to a validated finding.

    A tool does not have to build the pair itself: engine/validation.py stores the
    request and response bytes for a finding that survives a re-issue, which is
    the layer where the pair belongs. The pass reads both.
    """
    path = os.path.join(ROOT, "engine", "validation.py")
    if not os.path.isfile(path):
        return False
    return "proof_pair" in open(path, encoding="utf-8", errors="replace").read()


def status_of(tool_id, tools):
    row = tools.get(tool_id) or {}
    source = source_of(tool_id)
    return {
        "id": tool_id,
        "present": bool(source),
        "deprecated": bool(row.get("deprecated")),
        "replaced_by": row.get("replaced_by"),
        "counts": "_contract.count_requests" in source or "requests_sent" in source,
        "control": tool_id in controls.CONTROLS,
        "proof_pair": "proof_pair" in source or PIPELINE_PROOF,
        "doubt": doubt_of(tool_id),
    }


PIPELINE_PROOF = False


def main():
    global PIPELINE_PROOF
    PIPELINE_PROOF = pipeline_keeps_proof_pairs()
    tools = load_tools()
    body = []
    runnable_jobs = unrunnable_jobs = 0
    for capability, spec in sorted(whattotest.CAPABILITIES.items()):
        ids = [entry[0] if isinstance(entry, (tuple, list)) else entry
               for entry in spec.get("ids") or []]
        statuses = [status_of(tool_id, tools) for tool_id in ids]
        chosen = next((item for item in statuses
                       if item["present"] and not item["deprecated"]), None)
        runnable = bool(chosen and chosen["counts"] and chosen["control"] and chosen["proof_pair"])
        runnable_jobs += 1 if runnable else 0
        unrunnable_jobs += 0 if runnable else 1
        body.append("## %s - %s" % (capability, "runnable" if runnable else "NOT runnable"))
        body.append("")
        body.append("Role in the hunt: %s" % (spec.get("can_say") or "not recorded"))
        body.append("")
        body.append("| id | present | deprecated | counts requests | control written | proof pair |")
        body.append("| --- | --- | --- | --- | --- | --- |")
        for item in statuses:
            body.append("| `%s` | %s | %s | %s | %s | %s |" % (
                item["id"], "yes" if item["present"] else "no",
                "yes (%s)" % item["replaced_by"] if item["deprecated"] else "no",
                "yes" if item["counts"] else "no",
                "yes" if item["control"] else "no",
                "yes" if item["proof_pair"] else "no"))
        body.append("")
        if chosen is None:
            body.append("Chosen: none. Every id the map names for this job is missing from the "
                        "catalogue, so the job is unrunnable.")
        else:
            missing = [name for name, ok in (("a request count", chosen["counts"]),
                                             ("a control", chosen["control"]),
                                             ("a proof pair", chosen["proof_pair"])) if not ok]
            body.append("Chosen: `%s`." % chosen["id"])
            if missing:
                body.append("")
                body.append("Not runnable yet: missing %s." % ", ".join(missing))
        if chosen and chosen["doubt"]:
            body.append("")
            body.append("Doubt it settles: %s" % chosen["doubt"])
        body.append("")
    header = ["# The catalogue pass", "",
              "Generated by `scripts/catalogue_pass.py`. One section per job the map can route,",
              "with every candidate id in the map's own order and what each one has.", "",
              "Runnable jobs: %d. Not runnable: %d." % (runnable_jobs, unrunnable_jobs), "",
              "A job is runnable when its chosen tool is present, not deprecated, reports its own",
              "request count, has a control written for it, and a proof pair is kept - by the",
              "tool itself or by engine/validation.py, which stores the request and response",
              "bytes for a finding that survives a re-issue.", ""]
    print("\n".join(header + body))


if __name__ == "__main__":
    main()
