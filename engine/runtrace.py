"""One visible line per run, readable without opening a log.

A run that leaves only a case file makes the operator open a JSON document to
learn what happened. This module writes one line per run, in the same shape
every time, so a deployment can show movement at a glance:

    2026-12-20T21:58:12Z target=wolt.com program=wolt source=blackbox questions=4
    vulnerable=0 clean=2 cannot_determine=2 proven=0

Every field is a count or an identifier. Nothing from a finding's value, no
header, no body and no credential ever reaches the line: it is a status, not
evidence, and the evidence stays in the case file where it was measured.
"""

from __future__ import annotations

import datetime
import os
from typing import Any, Dict

VERDICTS = ("vulnerable", "clean", "cannot_determine")


def run_line(case: Dict[str, Any], source: str = "", at: str = "") -> str:
    """The one line for this run, built from a case file's own numbers."""

    questions = case.get("questions") or {}
    counts = {verdict: 0 for verdict in VERDICTS}
    for question in questions.values():
        verdict = str(question.get("verdict") or "cannot_determine")
        counts[verdict if verdict in counts else "cannot_determine"] += 1
    stamp = at or datetime.datetime.now(datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    fields = [stamp, "target=%s" % (case.get("target") or "unknown")]
    if case.get("program"):
        fields.append("program=%s" % case["program"])
    if source:
        fields.append("source=%s" % source)
    fields.append("questions=%d" % len(questions))
    fields.extend("%s=%d" % (verdict, counts[verdict]) for verdict in VERDICTS)
    fields.append("proven=%d" % counts["vulnerable"])
    return " ".join(fields)


def append(path: str, line: str) -> None:
    """Add one line to the trace file, creating its directory if needed."""

    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(line.rstrip("\n") + "\n")
