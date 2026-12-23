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

The same file also keeps the record of what an admin route changed in the
access layer, one line per action (``record_admin_action``).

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

from engine import contract
from engine import verdict as verdict_model

RUN_LOG_ENV = "ARSENAL_RUN_LOG"
ADMIN_LOG_ENV = "ARSENAL_ADMIN_LOG"

# The kinds of object an admin route may delete. A closed set, so a record that
# names something else is a bug rather than a new kind of object.
DELETABLE_KINDS = ("request", "caller")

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
    _write(record, RUN_LOG_ENV)
    return record


def record_admin_action(
    *,
    action: str,
    actor: str,
    object_kind: str,
    outcome: str = "done",
    reason: Optional[str] = None,
) -> Dict[str, Any]:
    """Write one line for an admin action that changed the access layer.

    The line carries the time, the action, who did it, what kind of object it
    was done to and how it ended. It deliberately carries nothing else: no
    object id, no label, no name, no address, no key. A deletion record that
    said what was deleted would keep exactly the data the deletion was asked to
    remove, and an id is the thread back to the person.

    Recording never raises: the change has already been saved when this is
    called, and a lost log line must not turn a successful deletion into an
    error the operator would retry.
    """
    if object_kind not in DELETABLE_KINDS:
        object_kind = "unknown"
    record: Dict[str, Any] = {
        "at": contract.isoformat(contract.utc_now()),
        "action": action,
        "actor": actor,
        "object": object_kind,
        "outcome": outcome,
    }
    if reason:
        record["reason"] = reason
    _write(record, ADMIN_LOG_ENV)
    return record


def _write(record: Dict[str, Any], path_env: str) -> None:
    """One JSON line to stderr, and to the file named by path_env when there is one."""
    line = json.dumps(record, ensure_ascii=False, sort_keys=True)
    try:
        print(line, file=sys.stderr, flush=True)
    except Exception:  # noqa: BLE001 - recording must never break the caller
        pass
    path = os.environ.get(path_env, "").strip()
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
