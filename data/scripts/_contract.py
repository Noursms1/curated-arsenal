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
    if _READ_COUNT["installed"]:
        # The same rule for the other kind of evidence: a tool that reads a file
        # sends nothing, so its traffic count is zero however much it examined.
        payload["files_examined"] = len(_READ_COUNT["files"])
        payload["bytes_examined"] = _READ_COUNT["bytes"]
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


# --------------------------------------------------------------------------
# How much of a file a tool examined
# --------------------------------------------------------------------------
# A tool that reads a file puts nothing on the wire, so `requests_sent` is zero
# for it and a clean answer from it would read as a run that examined nothing.
# The evidence has to be the reading itself, counted where the reading happens
# rather than typed into the payload afterwards: `count_reads()` installs the
# counter at `open()`, which is where every file read in the process starts, and
# the two numbers are what the process actually took out of its files.
#
# Two numbers, because one is not evidence. A file count with no bytes is a list
# of names, and a byte count with no file is a number from nowhere.
_READ_COUNT = {"files": set(), "bytes": 0, "installed": False}


class _CountingReader:
    """A file object that counts what a caller takes out of it.

    Every read path a file object offers is counted, including the iteration and
    `readinto` paths a zip reader uses, so a container is counted by the bytes it
    hands over and not by the bytes its header declares.
    """

    def __init__(self, handle, path):
        self._handle = handle
        self._path = path
        _READ_COUNT["files"].add(path)

    def _count(self, data):
        if isinstance(data, str):
            _READ_COUNT["bytes"] += len(data.encode("utf-8", "replace"))
        elif data:
            _READ_COUNT["bytes"] += len(data)
        return data

    def read(self, *args, **kwargs):
        return self._count(self._handle.read(*args, **kwargs))

    def readline(self, *args, **kwargs):
        return self._count(self._handle.readline(*args, **kwargs))

    def readlines(self, *args, **kwargs):
        return [self._count(line) for line in self._handle.readlines(*args, **kwargs)]

    def readinto(self, buffer):
        read = self._handle.readinto(buffer)
        if read:
            _READ_COUNT["bytes"] += read
        return read

    def __iter__(self):
        return self

    def __next__(self):
        return self._count(next(self._handle))

    def __enter__(self):
        self._handle.__enter__()
        return self

    def __exit__(self, *exc):
        return self._handle.__exit__(*exc)

    def __getattr__(self, name):
        return getattr(self._handle, name)


def count_reads():
    """Count the files and bytes this process reads. Safe to call more than once.

    Installed at every standard way of opening a file for reading: `open()` in the
    builtins, `io.open`, and `pathlib.Path.open` (which `read_text` and
    `read_bytes` both go through, and which holds its own reference to the opener
    so patching `io` alone leaves it uncounted). Only reads are counted: a tool
    that writes a report is not examining its input by writing.

    The limit, declared: a tool that reads through `os.open` and `os.read`
    directly is not counted, because there is no single place those pass through
    that also knows how many bytes came back. A tool like that reads as zero and
    its run is not-checked, which is the safe direction - an uncounted read is
    never a false clean.
    """
    if _READ_COUNT["installed"]:
        return
    import builtins
    import io
    import os as _os
    import pathlib

    def _wrap(handle, file, mode):
        if any(flag in mode for flag in ("w", "a", "x", "+")):
            return handle
        try:
            path = _os.path.realpath(_os.fspath(file))
        except TypeError:
            # A descriptor rather than a path: there is no file to name, and a
            # count with no name is not a reading this can stand on.
            return handle
        return _CountingReader(handle, path)

    original_open = builtins.open

    def counting_open(file, mode="r", *args, **kwargs):
        return _wrap(original_open(file, mode, *args, **kwargs), file, mode)

    original_path_open = pathlib.Path.open

    def counting_path_open(self, mode="r", *args, **kwargs):
        return _wrap(original_path_open(self, mode, *args, **kwargs), self, mode)

    builtins.open = counting_open
    io.open = counting_open
    pathlib.Path.open = counting_path_open
    _READ_COUNT["installed"] = True


def reads_examined():
    """How many files this process read, and how many bytes it took from them."""
    return {"files": len(_READ_COUNT["files"]), "bytes": _READ_COUNT["bytes"]}


def add_reads(payload):
    """Put the read counts on a payload a tool builds itself instead of with report()."""
    if isinstance(payload, dict) and _READ_COUNT["installed"]:
        payload["files_examined"] = len(_READ_COUNT["files"])
        payload["bytes_examined"] = _READ_COUNT["bytes"]
    return payload


def emit(payload, code=None):
    """Print the report as JSON, and exit non-zero when it is not a result."""
    print(json.dumps(payload, indent=2, ensure_ascii=False, default=str))
    if code is None:
        code = 0 if payload.get("status") == "completed" else 1
    sys.exit(code)
