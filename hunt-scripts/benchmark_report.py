#!/usr/bin/env python3
"""Measure the controls again and refuse a document whose numbers are not this measurement.

Problem: docs/BENCHMARK.md carried numbers a person produced once, the run at 7a79049 on 2026-12-22. Nothing re-measured them, so a change to a control, to a fixture or to a tool moved recall and coverage in the code and left the document saying what it said before. A number that only exists because someone typed it is a claim about a measurement, not a measurement.

Input: engine/controls.py (the controls and their negative twins), docs/TOOL-MATRIX.md (the per-tool rows the run schedules from), and the tool scripts in data/scripts that the controls are pointed at. Nothing is typed into the document by hand.

Output: a verdict, and the difference when there is one. --check measures every fixture, renders the document this tree would publish into a temporary file, reads the numbers out of that render and out of the committed docs/BENCHMARK.md, and exits non-zero naming every number or per-tool row that moved. It writes no file in the repository.

Date: 2026-12-23

Evidence: the comparison itself. A run on a tree whose controls have not moved prints ok and exits 0; the same command on the tree at a9b1241 measures 19 true positives, 14 true negatives, 1 test run failure and 4 cannot_determine, which is what the live part of docs/BENCHMARK.md states, and then refuses the document on 9 rows because its header and two tables still carry the oldest run embedded inside it.

What is compared, and what is not
    The numbers and the per-tool rows, not the bytes. The document carries a superseded
    copy of the report before it, quoted verbatim; the shape of that quote is a publication
    decision, not a measurement, and a byte comparison would fail on a document whose
    numbers are right. What protects the claim is that the stated numbers are the measured
    ones, so those are what this refuses to let drift.

    Rows inside a code fence are a quoted copy, not what the document states, so they are
    skipped: a document that quotes its predecessor is read as one run, not three. A fence
    that never closes is refused rather than guessed at.

Publication is not this script's job. It measures and it refuses a difference. Writing the
document is a decision and it goes through the run plan: scripts/benchmark.py --write
--plan <approved plan>, which is the path docs/RUN-PLAN.md governs. A CI job that
published would be a publication nobody approved.

Usage
    python3 hunt-scripts/benchmark_report.py --check
    python3 hunt-scripts/benchmark_report.py --check --timeout 45
"""
from __future__ import annotations

import argparse
import importlib.util
import os
import re
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

DOCUMENT = os.path.join(ROOT, "docs", "BENCHMARK.md")

# Rows that describe the machine or the moment, not the measurement. A check that compared
# them would fail on every commit and on every machine, which would make it a check on the
# calendar and the laptop.
PROVENANCE = {"project", "commit", "commit full", "measured", "python", "platform",
              "per-tool timeout"}

# `| label | value | ... |` is how every table in the document states a number.
ROW = re.compile(r"^\|\s*([^|]+?)\s*\|(.*)\|\s*$")
# A fence opens or closes a block the document quotes rather than states.
FENCE = re.compile(r"^(`{3,}|~{3,})")
# A per-tool row starts with a backticked tool id and has seven cells; a fixture-hash row
# starts with a backticked control id and has three.
TOOL_ROW = re.compile(r"^\|\s*`([^`]+)`\s*\|(.*)\|\s*$")


def _load(name, relative):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, relative))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


benchmark = _load("benchmark_under_report", os.path.join("scripts", "benchmark.py"))


def stated(text):
    """Every number the document states, keyed by its row label, last occurrence winning.

    The last occurrence is the live document: the report quotes the report it replaced
    above its own tables, so the earlier rows belong to the superseded copy.
    """
    numbers = {}
    fence = None
    for line in text.splitlines():
        line = line.strip()
        marker = FENCE.match(line)
        if marker:
            run = marker.group(1)
            if fence is None:
                fence = run
            elif run[0] == fence[0] and len(run) >= len(fence):
                fence = None
            continue
        if fence is not None:
            # Inside a quoted block: the superseded copy, not what this document states.
            continue
        if not line.startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        if len(cells) < 2 or set("".join(cells)) <= set("-: "):
            continue
        label = cells[0]
        if label in PROVENANCE:
            continue
        tool = TOOL_ROW.match(line)
        if tool:
            rest = [cell.strip() for cell in cells[1:]]
            if len(rest) == 6:
                numbers["tool %s" % tool.group(1)] = " | ".join(rest)
                continue
            if len(rest) == 2 and (re.fullmatch(r"`[0-9a-f]{64}`", rest[1])
                                   or rest[1] == "not a file, no hash"):
                numbers["fixture %s" % tool.group(1)] = rest[1]
                continue
        if label in ("term", "count", "state", "rate", "number", "field", "tool", "control"):
            continue
        numbers[label] = " | ".join(cell for cell in cells[1:] if cell)
    if fence is not None:
        raise ValueError("a code fence was never closed, so which rows are the live "
                         "document and which are a quoted copy cannot be decided")
    return numbers


def differences(measured, documented):
    """Every row where the measurement and the document disagree, as readable lines."""
    out = []
    for key in sorted(set(measured) | set(documented)):
        mine, theirs = measured.get(key), documented.get(key)
        if mine == theirs:
            continue
        out.append("  %-52s document: %-34s measured: %s"
                   % (key, theirs if theirs is not None else "(no such row)",
                      mine if mine is not None else "(no such row)"))
    return out


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="measure, compare with the committed document, refuse a difference")
    parser.add_argument("--timeout", type=int, default=45,
                        help="per-sample timeout in seconds, the one the document states")
    parser.add_argument("--quiet", action="store_true", help="only the verdict")
    args = parser.parse_args(argv)
    if not args.check:
        parser.error("--check is the only mode: this command never publishes. Publishing a "
                     "number is a decision, and the path for it is "
                     "`scripts/benchmark.py --write --plan`, under an approved plan")

    if not os.path.isfile(DOCUMENT):
        print("refused: there is no %s to check against"
              % os.path.relpath(DOCUMENT, ROOT), file=sys.stderr)
        return 1

    results = benchmark.measure(timeout=args.timeout)
    counts = benchmark.summarise(results)
    if not args.quiet:
        print("measured: %s" % ", ".join("%s=%d" % (key, value)
                                         for key, value in sorted(counts.items())))

    handle, rendered = tempfile.mkstemp(prefix="BENCHMARK.", suffix=".md")
    os.close(handle)
    try:
        # Rendered with no previous document: the check is about the numbers this tree
        # measures, and quoting the document it is checking into the comparison would put
        # the superseded rows into both sides of it.
        benchmark.write_report(results, path=rendered, timeout=args.timeout)
        with open(rendered, encoding="utf-8") as fh:
            measured = stated(fh.read())
    finally:
        os.unlink(rendered)
    try:
        with open(DOCUMENT, encoding="utf-8") as fh:
            documented = stated(fh.read())
    except ValueError as exc:
        print("refused: %s is not readable as a document: %s. The rows a reader would trust "
              "cannot be told apart from a quoted copy, so nothing can be compared."
              % (os.path.relpath(DOCUMENT, ROOT), exc), file=sys.stderr)
        return 1

    moved = differences(measured, documented)
    if not moved:
        print("ok: %s states the numbers this tree measures (%d rows compared)"
              % (os.path.relpath(DOCUMENT, ROOT), len(measured)))
        return 0
    print("refused: %s does not state the numbers this tree measures. A change to a control, "
          "a fixture or a tool moved a number and the document did not move with it, or the "
          "document was published from a different tree. %d row(s) disagree:\n\n"
          % (os.path.relpath(DOCUMENT, ROOT), len(moved)), file=sys.stderr)
    print("\n".join(moved) + "\n", file=sys.stderr)
    print("Publishing the corrected document is a decision, not this job's: run "
          "`python3 scripts/benchmark.py --write --plan <approved plan>` and commit the diff "
          "with the change that caused it.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
