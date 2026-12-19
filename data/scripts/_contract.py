# -*- coding: utf-8 -*-
"""The output contract every tool in this catalogue follows.

Two rules, both learned the hard way:

1. A tool's own failure must never look like a result. A request that timed out,
   a credential that was refused, a page that answered 500 - none of those are
   "no findings". They go in `diagnostics`, with `status` set to `not_checked`
   when the check could not run at all, and an `error` the engine can show.
2. Raw output is capped. A body, a banner, a certificate chain or a file listing
   can be megabytes. Each one is trimmed to a few hundred characters with a note
   saying what was cut, so the summary above it stays readable and the model
   never gets a wall of text where a finding should be.

`report()` builds the dict and `emit()` prints it; a tool that cannot run says so
through `not_checked()`. Everything is stdlib only, and this module lives beside
the tools so `import _contract` works from any of them.
"""
from __future__ import annotations

import json
import sys

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("firm", "tentative")
EXCERPT_LIMIT = 400
ENTRY_LIMIT = 200


def cap_text(text, limit=EXCERPT_LIMIT):
    """Trim one blob and say how much was cut."""
    if text is None:
        return "", ""
    if not isinstance(text, str):
        text = str(text)
    text = text.replace("\r\n", "\n").strip()
    if len(text) <= limit:
        return text, ""
    cut = len(text) - limit
    return (text[:limit].rstrip() + " ...",
            "[trimmed %d of %d characters]" % (cut, len(text)))


def cap_list(items, limit=ENTRY_LIMIT):
    """Trim a long collection and say how many entries were left out."""
    items = list(items or [])
    if len(items) <= limit:
        return items, ""
    return items[:limit], "[trimmed %d of %d entries]" % (len(items) - limit, len(items))


def evidence(kind, label, excerpt, limit=EXCERPT_LIMIT):
    text, note = cap_text(excerpt, limit)
    item = {"kind": str(kind), "label": str(label), "excerpt": text}
    if note:
        item["note"] = note
    return item


def finding(*, title, severity="medium", confidence="firm", kind=None, detail="",
            checked="", evidence_items=None, why_it_matters="", remediation=""):
    """One finding in the shape engine.findings reads."""
    severity = str(severity or "medium").strip().lower()
    if severity not in SEVERITIES:
        severity = "medium"
    confidence = str(confidence or "firm").strip().lower()
    if confidence not in CONFIDENCES:
        confidence = "firm"
    items = [dict(item) for item in (evidence_items or []) if item]
    return {
        "kind": str(kind or title).strip().lower().replace(" ", "_"),
        "title": str(title).strip(),
        "severity": severity,
        "confidence": confidence,
        "detail": str(detail or title).strip(),
        "checked": str(checked or ""),
        "why_it_matters": str(why_it_matters or ""),
        "remediation": str(remediation or ""),
        "evidence": items,
    }


def summary_line(target, findings, results_note="", diagnostics=()):
    """The one line a reader sees above the detail."""
    diagnostics = list(diagnostics or [])
    where = target or "target"
    if findings:
        line = "%s: %d finding(s)" % (where, len(findings))
    else:
        line = "%s: no findings" % where
    if results_note:
        line += "; " + results_note
    if diagnostics:
        line += "; %d check(s) did not run" % len(diagnostics)
    return line + "."


def report(*, tool, target=None, status="completed", summary=None, findings=None,
           results=None, diagnostics=None, error=None, extra=None):
    """Assemble a tool report. `findings` entries must be dicts, never strings."""
    findings = [item for item in (findings or []) if isinstance(item, dict)]
    diagnostics = [item for item in (diagnostics or []) if item]
    payload = {
        "tool": tool,
        "target": target,
        "status": status,
        "summary": summary if summary is not None
                   else summary_line(target, findings, diagnostics=diagnostics),
        "findings": findings,
        "diagnostics": diagnostics,
        "results": results if results is not None else {},
    }
    if error:
        payload["error"] = str(error)
    if _REQUEST_COUNT["installed"]:
        # Only when the tool counted: a number nobody measured is worse than no
        # number at all.
        payload["requests_sent"] = _REQUEST_COUNT["sent"]
    for key, value in (extra or {}).items():
        payload.setdefault(key, value)
    return payload


def not_checked(*, tool, target=None, reason, check="request", results=None):
    """The check did not run. This is not a clean result."""
    reason = str(reason or "the check did not run")
    return report(
        tool=tool,
        target=target,
        status="not_checked",
        summary="Not checked: %s (%s)." % (target or "target", reason),
        findings=[],
        results=results,
        diagnostics=[{"check": check, "message": reason}],
        error=reason,
    )


# --------------------------------------------------------------------------
# How much traffic a tool sent
# --------------------------------------------------------------------------
# A cap on tool processes is not a cap on a live target: one process can send
# thousands of requests. Every tool that makes HTTP requests calls
# count_requests() before it starts, and the envelope it prints carries
# `requests_sent`.
#
# The counter sits on http.client.HTTPConnection.request, which is the one place
# every HTTP request in the process passes through: requests and urllib3 use it,
# urllib uses it, and each redirect hop and each retry is its own call. A request
# is counted when the tool issues it, so a run that died on request 41 says 41.
_REQUEST_COUNT = {"sent": 0, "installed": False}


def count_requests():
    """Count the HTTP requests this process issues. Safe to call more than once."""
    if _REQUEST_COUNT["installed"]:
        return
    import http.client

    # requests and urllib3 do not call http.client's request(): urllib3 defines
    # its own on a subclass, so the base class alone counts nothing. Every class
    # that can put a request on the wire is patched.
    targets = [http.client.HTTPConnection]
    try:
        import urllib3.connection as _u3

        targets.append(_u3.HTTPConnection)
    except Exception:                                  # noqa: BLE001 - optional
        pass
    for cls in targets:
        original = cls.request

        def request(self, method, url, *args, _original=original, **kwargs):
            _REQUEST_COUNT["sent"] += 1
            return _original(self, method, url, *args, **kwargs)

        cls.request = request
    _REQUEST_COUNT["installed"] = True


def requests_sent():
    """How many HTTP requests this process has issued."""
    return _REQUEST_COUNT["sent"]


def add_requests_sent(payload):
    """Put the count on a payload a tool builds itself instead of with report()."""
    if isinstance(payload, dict) and _REQUEST_COUNT["installed"]:
        payload["requests_sent"] = _REQUEST_COUNT["sent"]
    return payload


def emit(payload, code=None):
    """Print the report as JSON, and exit non-zero when it is not a result."""
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
    if code is None:
        code = 0 if payload.get("status") == "completed" else 1
    sys.exit(code)
