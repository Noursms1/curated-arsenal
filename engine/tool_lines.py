# -*- coding: utf-8 -*-
"""What each tool in one scan did, in the tool's own words.

A scan answered "5 tools, 4 not checked" and left the reader to open a log to
find out why. This module answers the four questions a row has to answer
without a log:

  what was invoked          every tool the planner offered and the run started;
  what each one decided     examined, refused by the target with its status, or
                            could not check, with the reason the tool gave;
  what the examined sent    the count the tool keeps itself, requests or reads;
  what the run supports     one sentence, read from the verdict tally and never
                            computed here.

The last point is the rule this module is built around: it does not decide a
verdict. `engine/verdict.py` owns that, and every line here is derived from what
the verdict already said plus what the tool already printed. If a line ever
disagrees with the verdict, the line is wrong.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

EXAMINED = "examined"
REFUSED = "refused"
NOT_CHECKED = "could_not_check"
FAILED = "failed"
DECISIONS = (EXAMINED, REFUSED, NOT_CHECKED, FAILED)

REFUSAL_STATUSES = (401, 403, 429, 500, 502, 503, 504)


def _first(items: Any) -> Optional[Dict[str, Any]]:
    for item in items or []:
        if isinstance(item, dict) and (item.get("message") or item.get("check")):
            return item
    return None


def _refusal_status(text: str) -> Optional[int]:
    for code in REFUSAL_STATUSES:
        if str(code) in text:
            return code
    return None


def _evidence(payload: Dict[str, Any]) -> Optional[str]:
    """The count the tool kept, named so a reader knows what was counted."""
    parsed = payload.get("parsed") if isinstance(payload.get("parsed"), dict) else {}
    for source in (parsed, payload):
        sent = source.get("requests_sent")
        if isinstance(sent, int) and not isinstance(sent, bool):
            return "%d request%s sent" % (sent, "" if sent == 1 else "s")
        read = source.get("files_examined")
        if isinstance(read, int) and not isinstance(read, bool):
            return "%d file%s read" % (read, "" if read == 1 else "s")
    return None


def line_for(payload: Dict[str, Any]) -> Dict[str, Any]:
    """One tool's line: what it decided, why, and what it examined."""
    payload = payload if isinstance(payload, dict) else {}
    parsed = payload.get("parsed") if isinstance(payload.get("parsed"), dict) else {}
    verdict = payload.get("verdict") if isinstance(payload.get("verdict"), dict) else {}
    word = str(verdict.get("verdict") or "")
    status = str(payload.get("status") or parsed.get("status") or "").strip().lower()
    diagnostic = _first(parsed.get("diagnostics")) or _first(payload.get("diagnostics"))
    error = str(parsed.get("error") or payload.get("error") or "").strip()
    reason = str((diagnostic or {}).get("message") or error or "").strip()

    line = {
        "tool": payload.get("tool_id") or "unknown",
        "version": payload.get("tool_version"),
        "decision": NOT_CHECKED,
        "reason": reason,
        "evidence": _evidence(payload),
        "status": status or None,
        "findings": len(parsed.get("findings") or []),
        "verdict": word or None,
    }

    if word in ("found", "no_finding_in_checked_scope"):
        # The verdict has already decided this run examined something; the line
        # repeats it and adds the count, and never the other way round.
        line["decision"] = EXAMINED
        if word == "no_finding_in_checked_scope":
            line["reason"] = reason or "the check ran and found nothing"
        return line

    refusal = _refusal_status(reason) or _refusal_status(error)
    if refusal:
        line["decision"] = REFUSED
        line["status"] = refusal
        line["reason"] = reason or "the target answered HTTP %d" % refusal
        return line

    if status in ("error", "failed", "timeout") or parsed.get("timed_out"):
        line["decision"] = FAILED
        line["reason"] = reason or "the tool did not finish"
        return line

    line["reason"] = reason or "the tool reported no reason"
    return line


def build(results: List[Dict[str, Any]], verdicts: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Every line, and the one sentence the whole run supports."""
    lines = [line_for(item) for item in results or [] if isinstance(item, dict)]
    counts = {name: 0 for name in DECISIONS}
    for line in lines:
        counts[line["decision"]] = counts.get(line["decision"], 0) + 1

    verdicts = verdicts if isinstance(verdicts, dict) else {}
    found = int(verdicts.get("found") or 0)
    clean = int(verdicts.get("no_finding_in_checked_scope") or 0)
    if found:
        supports = "the run supports %d finding%s" % (found, "" if found == 1 else "s")
    elif clean:
        supports = "the run supports no finding in the checked scope"
    else:
        supports = "the run supports nothing: no check completed"

    parts = []
    if counts.get(EXAMINED):
        parts.append("%d examined" % counts[EXAMINED])
    if counts.get(REFUSED):
        parts.append("%d refused by the target" % counts[REFUSED])
    if counts.get(NOT_CHECKED):
        parts.append("%d could not check" % counts[NOT_CHECKED])
    if counts.get(FAILED):
        parts.append("%d failed" % counts[FAILED])
    invoked = len(lines)
    sentence = "%d tool%s invoked: %s. %s." % (
        invoked, "" if invoked == 1 else "s",
        ", ".join(parts) if parts else "none reported",
        supports[0].upper() + supports[1:])

    return {"lines": lines, "counts": counts, "invoked": invoked, "supports": supports,
            "sentence": sentence}
