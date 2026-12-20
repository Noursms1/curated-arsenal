"""One visible line per run, readable without opening a log.

A run that leaves only a case file makes the operator open a JSON document to
learn what happened. This module writes one line per run, in the same shape
every time, so a deployment can show movement at a glance:

    2026-12-20T21:58:12Z target=wolt.com program=wolt source=blackbox questions=4
    vulnerable=0 clean=2 cannot_determine=2 proven=0 clean_on_application=1
    clean_on_manufactured=1 clean_on_unlabelled=0

The last three fields say what a clean was clean *on*: a parameter the application
publishes, or a probe we assembled to have something to send. A clean on the second
is not a clean on the first, so the line separates them instead of letting one
`clean` count stand for both. `unlabelled` is an attempt recorded before the case
file carried the distinction.

Every field is a count or an identifier. Nothing from a finding's value, no
header, no body and no credential ever reaches the line: it is a status, not
evidence, and the evidence stays in the case file where it was measured.
"""

from __future__ import annotations

import datetime
import os
from typing import Any, Dict, List
from urllib.parse import parse_qsl, urlsplit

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
    fields = [stamp] + _target_fields(case.get("target"))
    if case.get("program"):
        fields.append("program=%s" % case["program"])
    if source:
        fields.append("source=%s" % source)
    fields.append("questions=%d" % len(questions))
    fields.extend("%s=%d" % (verdict, counts[verdict]) for verdict in VERDICTS)
    fields.append("proven=%d" % counts["vulnerable"])
    by_surface = {surface: 0 for surface in ("application", "manufactured", "unlabelled")}
    for question in questions.values():
        if str(question.get("verdict")) != "clean":
            continue
        surface = question.get("surface")
        by_surface[surface if surface in by_surface else "unlabelled"] += 1
    fields.extend("clean_on_%s=%d" % (name, by_surface[name]) for name in by_surface)
    return " ".join(fields)


def _target_fields(target: Any) -> List[str]:
    """What was asked, as a host, a path and the parameter *names* - never a value.

    The line has to say which surface the run asked: `/?q=probe` and
    `/oauth/authorize?...redirect_uri=` are different questions on the same host.
    It also has to stay safe to read: a query value can be a token, a session id or
    a probe that looks like a credential, so the values stay in the case file and
    the line keeps only the names.
    """
    text = str(target or "").strip()
    if not text:
        return ["target=unknown"]
    parts = urlsplit(text)
    if not parts.netloc:
        return ["target=%s" % text]
    fields = ["target=%s" % parts.netloc]
    if parts.path:
        fields.append("path=%s" % parts.path)
    names = sorted({name for name, _ in parse_qsl(parts.query, keep_blank_values=True) if name})
    if names:
        fields.append("params=%s" % ",".join(names))
    return fields


def append(path: str, line: str) -> None:
    """Add one line to the trace file, creating its directory if needed."""

    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory, exist_ok=True)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(line.rstrip("\n") + "\n")
