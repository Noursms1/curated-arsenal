# -*- coding: utf-8 -*-
"""What one run's result is worth, in one of three words, decided from the run.

The defect this exists to stop: a tool that checked nothing prints an empty
finding list, the empty list reads as "the target is clean", and the work is
billed as if something had been examined. Silence is not a result until the run
shows it looked.

    found           a finding that carries what produced it: the request and
                    response, or the evidence a static check recorded.
    clean-checked   the run counted what it examined and found nothing.
    not-checked     everything else. Never billable, never presented as clean.

Two things decide it, and neither is the tool's word about itself:

  * the finding list, read through the same container gate the record uses, so a
    claim with nothing behind it is not a finding here either;
  * `requests_sent`, the count `data/scripts/_contract.py` keeps at
    `http.client` when a tool calls `count_requests()`. It is the one number in
    this catalogue that a tool does not type itself.

The producer is checked in the tool's source, not taken on trust: a tool whose
script never calls the counter cannot be clean-checked on a number it printed,
because the number would be a claim. That is the whole contract, one field and
one producer, and it is the same for every tool. A tool that does not count is
not-checked, which is the honest answer for it until it does.

What this module does not do: it does not decide whether a finding is a real
vulnerability (engine.proof and engine.acceptance own that), and it does not
price anything. It answers one question, "did this run do work that can be
billed", and it answers it from the run.
"""
from __future__ import annotations

import ast
import os
from typing import Any, Dict, Iterable, List, Optional, Tuple

from engine import container

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

FOUND = "found"
CLEAN_CHECKED = "clean-checked"
NOT_CHECKED = "not-checked"

VERDICTS = (FOUND, CLEAN_CHECKED, NOT_CHECKED)

# The two that are work. A run that examined nothing is not work, however long
# it took and however much output it printed.
BILLABLE = (FOUND, CLEAN_CHECKED)

# The one number that can prove a run looked, and the call that has to be in the
# tool's source for it to mean anything. `_contract.count_requests()` counts at
# http.client, so redirects and retries are counted and a number typed into a
# payload is not.
EVIDENCE_FIELD = "requests_sent"
EVIDENCE_PRODUCERS = ("count_requests", "add_requests_sent")

# Why a run got the verdict it got. A closed set: a reason a reader cannot look
# up is a sentence nobody can act on.
REASONS = (
    "found_with_pair",
    "checked_and_clean",
    "no_payload",
    "finding_without_pair",
    "tentative_only",
    "not_checked_status",
    "error_reported",
    "run_failed",
    "run_partial",
    "truncated",
    "diagnostics",
    "nothing_to_scan",
    "no_count",
    "evidence_zero",
    "producer_missing",
    "undecided",
)


class VerdictMissing(ValueError):
    """A run record arrived with no verdict, or with one this build cannot read."""


# --------------------------------------------------------------------------
# Is the count real?
# --------------------------------------------------------------------------
_COUNTERS: Dict[Tuple[str, float], bool] = {}


def _dotted(node: ast.AST) -> Optional[str]:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return None


def keeps_the_count_in_source(text: str) -> bool:
    """Whether this source calls the counter that makes `requests_sent` real.

    Read from the syntax tree, so a comment that mentions the count is not a
    count and a differently spaced call still resolves. This is the predicate
    for a caller that holds the text rather than a path: `engine.tally` counts
    how many live tools keep the counter from the registry, and at a commit it
    reads the source out of git instead of off disk. One predicate, two
    readers, so a number about the counter and a verdict about a run cannot
    disagree.
    """
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            name = _dotted(node.func) or ""
            if name.split(".")[-1] in EVIDENCE_PRODUCERS:
                return True
    return False


def keeps_the_count(script_path: Optional[str]) -> bool:
    """Whether this script calls the counter that makes `requests_sent` real.

    Read from the syntax tree, so a comment that mentions the count is not a
    count and a differently spaced call still resolves. Cached per file mtime.
    """
    if not script_path or not os.path.isfile(script_path):
        return False
    try:
        key = (script_path, os.path.getmtime(script_path))
        if key in _COUNTERS:
            return _COUNTERS[key]
        with open(script_path, "r", encoding="utf-8-sig", errors="replace") as handle:
            text = handle.read()
    except OSError:
        return False
    found = keeps_the_count_in_source(text)
    _COUNTERS[key] = found
    return found


def script_for(tool: Optional[Dict[str, Any]]) -> Optional[str]:
    """The file a registry record points at, or None when it points nowhere."""
    path = str((tool or {}).get("file_path") or "")
    if not path:
        return None
    return os.path.join(BASE_DIR, path)


# --------------------------------------------------------------------------
# The decision
# --------------------------------------------------------------------------
def _result(verdict: str, reason: str, sentence: str,
            evidence: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {
        "verdict": verdict,
        "billable": verdict in BILLABLE,
        "reason": reason,
        "sentence": sentence,
        "evidence": evidence,
    }


def _sources(payload: Dict[str, Any]) -> List[Dict[str, Any]]:
    out = [payload]
    parsed = payload.get("parsed")
    if isinstance(parsed, dict):
        out.append(parsed)
    return out


def _number(payload: Dict[str, Any], field: str) -> Optional[int]:
    for source in _sources(payload):
        value = source.get(field)
        if isinstance(value, bool) or value is None:
            continue
        if isinstance(value, int):
            return value
        if isinstance(value, float) and value == int(value):
            return int(value)
        if isinstance(value, str) and value.strip().isdigit():
            return int(value.strip())
    return None


def _tentative(finding: Dict[str, Any]) -> bool:
    return str(finding.get("confidence") or "").strip().lower() == "tentative"


def decide(payload: Any, *, script_path: Optional[str] = None) -> Dict[str, Any]:
    """The verdict for one run, from the run's own payload.

    The order is the argument: a finding that carries its evidence is a result
    whatever else the run did; then every way a run can fail to examine anything
    is named before a clean answer is considered; and a clean answer needs the
    count, from a tool that keeps it.
    """
    if not isinstance(payload, dict):
        return _result(NOT_CHECKED, "no_payload",
                       "Not checked: there is no result to read, so nothing was examined.")

    findings = [item for item in payload.get("findings") or [] if isinstance(item, dict)]
    promotable = [item for item in findings if container.is_promotable(item)]
    solid = [item for item in promotable if not _tentative(item)]
    if solid:
        count = len(solid)
        return _result(
            FOUND, "found_with_pair",
            "Found: %d finding%s, each carrying what produced it."
            % (count, "" if count == 1 else "s"))
    if promotable:
        return _result(
            NOT_CHECKED, "tentative_only",
            "Not checked: %d tentative detection%s, which %s a lead and not a result."
            % (len(promotable), "" if len(promotable) == 1 else "s",
               "is" if len(promotable) == 1 else "are"))
    if findings:
        return _result(
            NOT_CHECKED, "finding_without_pair",
            "Not checked: %d finding%s without the request and response that produced %s, "
            "so nothing can be re-issued."
            % (len(findings), "" if len(findings) == 1 else "s",
               "it" if len(findings) == 1 else "them"))

    status = str(payload.get("status") or "").strip().lower()
    if status in ("not_checked", "denied"):
        return _result(NOT_CHECKED, "not_checked_status",
                       "Not checked: the run reported that it could not run the check.")
    if status in ("error", "failed", "timeout") or payload.get("timed_out") \
            or payload.get("missing_dependency"):
        return _result(NOT_CHECKED, "run_failed",
                       "Not checked: the run did not finish, so its silence says nothing "
                       "about the target.")
    if payload.get("error") or (isinstance(payload.get("parsed"), dict)
                                and payload["parsed"].get("error")):
        return _result(NOT_CHECKED, "error_reported",
                       "Not checked: the tool reported an error, and an error is not a "
                       "finding-free answer.")
    if payload.get("stdout_truncated") or payload.get("stderr_truncated"):
        return _result(NOT_CHECKED, "truncated",
                       "Not checked: the output was cut, so what the tool saw is not all "
                       "that it said.")
    if status == "partial":
        return _result(NOT_CHECKED, "run_partial",
                       "Not checked: part of the run did not finish, so its silence is "
                       "not a clean result.")
    diagnostics = [item for item in payload.get("diagnostics") or [] if item]
    if diagnostics:
        return _result(
            NOT_CHECKED, "diagnostics",
            "Not checked: %d check%s could not complete, so the empty finding list is not "
            "a clean result." % (len(diagnostics),
                                 "" if len(diagnostics) == 1 else "s"))

    counted = _number(payload, EVIDENCE_FIELD)
    if counted is None:
        return _result(
            NOT_CHECKED, "no_count",
            "Not checked: the run counted nothing it examined, so its silence is not a "
            "clean result.")
    if not keeps_the_count(script_path):
        return _result(
            NOT_CHECKED, "producer_missing",
            "Not checked: the tool prints a count it does not keep, so its own output "
            "cannot show what it examined.")
    if counted < 1:
        return _result(
            NOT_CHECKED, "evidence_zero",
            "Not checked: the run counted %d %s, so the empty finding list is not a clean "
            "result." % (counted, EVIDENCE_FIELD),
            {"field": EVIDENCE_FIELD, "value": counted})
    return _result(
        CLEAN_CHECKED, "checked_and_clean",
        "Checked and clean: the run counted %d %s and found nothing."
        % (counted, EVIDENCE_FIELD),
        {"field": EVIDENCE_FIELD, "value": counted})


def attach(payload: Dict[str, Any], *, tool: Optional[Dict[str, Any]] = None,
           script_path: Optional[str] = None) -> Dict[str, Any]:
    """Put the verdict on a run payload. Every payload leaves with one."""
    if isinstance(payload, dict):
        payload["verdict"] = decide(
            payload, script_path=script_path or script_for(tool))
    return payload


def not_checked(reason: str, sentence: str) -> Dict[str, Any]:
    """A verdict for a run that never produced a payload, with the reason it names."""
    return _result(NOT_CHECKED, reason if reason in REASONS else "undecided", sentence)


def require(value: Any) -> str:
    """The verdict a record may be written with, or a refusal.

    Called where runs are recorded. A record with no verdict, or with a word this
    build does not know, is a defect in the caller rather than a run that failed:
    it is refused here, before anything is written, so no durable record can say
    a run happened without saying what it was worth.
    """
    if isinstance(value, dict):
        value = value.get("verdict")
    text = str(value or "").strip()
    if text not in VERDICTS:
        raise VerdictMissing(
            "a run record needs a verdict, one of %s, not %r"
            % (", ".join(VERDICTS), value))
    return text


def tally(items: Iterable[Any]) -> Dict[str, Any]:
    """The verdicts of one order's runs, counted, and the sentence that adds them.

    `billable` is a count of runs, not of findings: an order of ten runs where
    four examined something is four billable runs and six that are not, and the
    two numbers are never added together.
    """
    counts = {verdict: 0 for verdict in VERDICTS}
    total = 0
    for item in items or []:
        if isinstance(item, dict):
            item = item.get("verdict")
        text = str(item or "").strip()
        if text not in counts:
            continue
        counts[text] += 1
        total += 1
    billable = counts[FOUND] + counts[CLEAN_CHECKED]
    return {
        "counts": counts,
        "billable": billable,
        "not_billable": counts[NOT_CHECKED],
        "total": total,
        "sentence": ("%d of %d run(s) can be billed: %d found something and %d examined "
                     "the target and found nothing. %d examined nothing and cannot be "
                     "billed." % (billable, total, counts[FOUND], counts[CLEAN_CHECKED],
                                  counts[NOT_CHECKED])),
    }
