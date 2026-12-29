# -*- coding: utf-8 -*-
"""What each key did: one entry per authenticated tool call, kept durably.

The gap this closes is not monitoring. It is that a token was handed to someone
outside and nothing recorded what that token did, so a question from a platform
about a scan had no answer that was not a guess. Every authenticated tool call
now leaves one entry - the caller's label, the tool, the target, when, and how
the call ended - and the admin view can read them.

A record, not a monitor: nothing here alerts, polls, or reads a customer's
result on anyone's behalf. It stores what the request already said about itself
and nothing else. No key, no hash and no credential is ever written, and the
entry for a refusal says the call was refused rather than what would have run.
A read-only question a key asks about its own record leaves an entry too, of its
own kind (`query`): who asked, about which program, and when, so a read is as
visible on this surface as a run.

Bounded on purpose. A serverless deployment has no log the owner can query and
no filesystem that keeps anything, so the entries live in the same state store
the access layer uses, capped at MAX_ENTRIES and MAX_BYTES, oldest dropped
first. Losing the oldest line of an audit trail is bad; refusing a caller's
request because the trail is full would be worse, so a failed write never fails
the call.
"""
from __future__ import annotations

import datetime
import json
from typing import Any, Dict, List, Optional

from engine import access

MAX_ENTRIES = 2000
MAX_BYTES = 2 * 1024 * 1024
DOC_VERSION = 1

# How a call ended. A closed set: an outcome a reader cannot look up is a word
# that answers no question. A read-only question a key asks about its own record
# is its own kind, so it is visible on this surface without being counted as a
# run: what the key asked, about which program, and when.
KINDS = ("run", "refused", "query")


def store_from_env():
    """The deployment's store, under a usage key of its own."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(
            base.url, base.token, "%s:usage" % base.prefix
        )
    return access.FileStateStore(base.path + ".usage.json")


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _size(doc: Dict[str, Any]) -> int:
    return len(json.dumps(doc, ensure_ascii=False))


def _prune(doc: Dict[str, Any]) -> int:
    """Drop the oldest entries until the document fits both limits."""
    entries = doc.get("entries") or []
    dropped = 0
    while len(entries) > MAX_ENTRIES:
        entries.pop(0)
        dropped += 1
    while len(entries) > 1 and _size(dict(doc, entries=entries)) > MAX_BYTES:
        entries.pop(0)
        dropped += 1
    doc["entries"] = entries
    return dropped


class Usage:
    """The usage record, read and written through a state store."""

    def __init__(self, store=None):
        self.store = store if store is not None else store_from_env()

    def _load(self) -> Dict[str, Any]:
        try:
            doc = self.store.load_doc()
        except access.StateUnavailable:
            return {"version": DOC_VERSION, "entries": []}
        if not isinstance(doc, dict):
            return {"version": DOC_VERSION, "entries": []}
        doc["version"] = DOC_VERSION
        entries = doc.get("entries")
        doc["entries"] = [row for row in entries if isinstance(row, dict)] if isinstance(entries, list) else []
        return doc

    def record(self, *, kind: str = "run", label: Optional[str] = None,
               caller_id: Optional[str] = None, route: Optional[str] = None,
               tool: Optional[str] = None, target: Optional[str] = None,
               outcome: Optional[str] = None, http_status: Optional[int] = None,
               verdict: Optional[str] = None, scan_id: Optional[str] = None,
               at: Optional[str] = None) -> Optional[Dict[str, Any]]:
        """Append one entry. Never raises: losing a line must not fail a call."""
        entry = {
            "at": at or _now(),
            "kind": kind if kind in KINDS else "run",
            "label": str(label) if label else None,
            "caller_id": str(caller_id) if caller_id else None,
            "route": str(route) if route else None,
            "tool": str(tool) if tool else None,
            "target": str(target) if target else None,
            "outcome": str(outcome) if outcome else None,
            "http_status": int(http_status) if isinstance(http_status, int) else None,
            "verdict": str(verdict) if verdict else None,
            "scan_id": str(scan_id) if scan_id else None,
        }
        try:
            doc = self._load()
            doc["entries"].append(entry)
            dropped = _prune(doc)
            if dropped:
                doc["dropped"] = int(doc.get("dropped") or 0) + dropped
            self.store.save_doc(doc)
        except Exception:  # noqa: BLE001 - a record that cannot be written is not a failed call
            return None
        return entry

    def entries(self, label: Optional[str] = None, limit: int = 50,
                kind: Optional[str] = None) -> List[Dict[str, Any]]:
        """Newest first, optionally narrowed to one label."""
        rows = self._load()["entries"]
        if label is not None:
            rows = [row for row in rows if (row.get("label") or None) == label]
        if kind is not None:
            rows = [row for row in rows if (row.get("kind") or None) == kind]
        rows = list(reversed(rows))
        return rows[:max(1, int(limit))]

    def counts(self) -> Dict[str, Any]:
        """Calls per label, and per outcome, over what is kept."""
        rows = self._load()["entries"]
        by_label: Dict[str, int] = {}
        by_outcome: Dict[str, int] = {}
        for row in rows:
            label = row.get("label") or "unknown"
            by_label[label] = by_label.get(label, 0) + 1
            outcome = row.get("outcome") or "unknown"
            by_outcome[outcome] = by_outcome.get(outcome, 0) + 1
        return {"by_label": by_label, "by_outcome": by_outcome, "total": len(rows)}

    def storage(self) -> Dict[str, Any]:
        doc = self._load()
        return {
            "entries_kept": len(doc["entries"]),
            "max_entries": MAX_ENTRIES,
            "bytes": _size(doc),
            "max_bytes": MAX_BYTES,
            "dropped": int(doc.get("dropped") or 0),
        }
