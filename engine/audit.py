# -*- coding: utf-8 -*-
"""The run record: one line per tool run, with who asked and under what scope.

Every tool run writes a record carrying the scan id, the program, the scope
entry it ran under, whether that entry was verified against a committed scope
file or only attested by the caller, the caller's key label, the tool, the
outcome, and the verdict: what the run was worth, in the three words
engine.verdict defines. The verdict is the one field the record refuses to be
written without. A caller that forgets it, or passes a word this build does not
know, gets a refusal before anything is written, because a durable record that
says a run happened without saying whether anything was examined is the record
this project cannot afford to keep.

Two sinks, because a serverless filesystem is read-only:

  * one JSON line on stderr, which Vercel keeps in Runtime Logs;
  * optionally, an append-only JSONL file at ARSENAL_RUN_LOG, for a deployment
    with a writable volume.

Recording never raises: a failure to write the record must not fail the run,
and the record never contains a key, a hash or a secret.
"""
from __future__ import annotations

import json
import os
import sys
import threading
from typing import Any, Dict, Optional

from engine import verdict as verdict_model

RUN_LOG_ENV = "ARSENAL_RUN_LOG"

_LOCK = threading.Lock()


def record_run(
    *,
    scan_id: str,
    key_label: Optional[str],
    program: Optional[str],
    scope_entry: Optional[str],
    verification: Optional[str],
    attested_by: Optional[str],
    tool_id: Optional[str],
    tool_version: Optional[str],
    target: Optional[str],
    status: str,
    http_status: int,
    verdict: str,
    verdict_reason: str = "",
    duration_ms: int = 0,
    extra: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Write one run record and return it.

    Never raises for a sink that failed: losing a log line must not fail a run.
    It does raise VerdictMissing for a record with no verdict, because that is
    not a sink failure, it is a caller that tried to record a run without
    saying what it was worth.
    """
    word = verdict_model.require(verdict)
    record: Dict[str, Any] = {
        "scan_id": scan_id,
        "key_label": key_label,
        "program": program,
        "scope_entry": scope_entry,
        "verification": verification,
        "attested_by": attested_by,
        "tool_id": tool_id,
        "tool_version": tool_version,
        "target": target,
        "status": status,
        "http_status": http_status,
        "verdict": word,
        "verdict_reason": verdict_reason or None,
        "billable": word in verdict_model.BILLABLE,
        "duration_ms": duration_ms,
    }
    if extra:
        for name, value in extra.items():
            record.setdefault(name, value)
    line = json.dumps(record, ensure_ascii=False, sort_keys=True)
    try:
        print(line, file=sys.stderr, flush=True)
    except Exception:  # noqa: BLE001 - recording must never break a run
        pass
    path = os.environ.get(RUN_LOG_ENV, "").strip()
    if path:
        try:
            with _LOCK:
                directory = os.path.dirname(path)
                if directory:
                    os.makedirs(directory, exist_ok=True)
                with open(path, "a", encoding="utf-8") as handle:
                    handle.write(line + "\n")
        except OSError:
            pass
    return record
