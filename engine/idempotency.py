# -*- coding: utf-8 -*-
"""One intention, one scan: what a repeated request is answered with.

A caller that retries - a dropped connection, a queue that redelivered, a script
with a retry loop - used to spend a second scan and produce a second scan id for
one intention. Two runs of the same tool against the same target with the same
arguments is not two pieces of work; it is one piece of work done twice, and the
traffic is real whether or not anyone meant it.

So a run may carry a key. The key is the caller's, bound to the caller's own
identity: two callers using the same word are two records, and one caller reusing
the word for a different request is told so by name instead of being handed
someone else's run.

The digest is what makes "the same request" mean something a reader can check.
It covers the tool and its version, the arguments, the targets, the program and
the scope mode the request names, the sentence of the program's policy the gate
stood on, and the hash of an uploaded file when there is one. Two requests that
differ in any of those are two requests, whatever key they carry; two requests
that agree in all of them are one.

States, and why there is one more than the obvious four:

    accepted   the record exists and the run has not started
    running    the run started
    done       the run finished and its result was recorded
    failed     the run finished and did not produce a result
    UNKNOWN    not stored: what a reader says about a record that was accepted or
               running and never finished, which is a process that died. Saying
               "failed" would claim the tool ran and failed; saying "done" would
               claim it finished. Nobody knows, and the record says so.

A record that is still fresh in accepted or running is a request in flight, not a
question about the past, so a second copy of it is refused as in progress rather
than answered with a scan id it does not have yet.

Bounded like the usage record: capped entries and bytes, oldest dropped first,
and a write that cannot happen never fails the run it is describing.
"""
from __future__ import annotations

import datetime
import hashlib
import json
from typing import Any, Dict, Optional, Tuple

from engine import access

HEADER = "Idempotency-Key"
MAX_ENTRIES = 2000
MAX_BYTES = 2 * 1024 * 1024
DOC_VERSION = 1

# How long a record answers for. Past this, the key is new again: an idempotency
# record is about a retry, and a retry of last month's request is a new request.
RETENTION_SECONDS = 7 * 24 * 3600

# How long accepted or running may stay unfinished before a reader calls it
# UNKNOWN. Longer than any tool's own timeout, so a run still inside its own
# clock is never reported as lost.
STALE_SECONDS = 900

STORED_STATES = ("accepted", "running", "done", "failed")
UNKNOWN = "UNKNOWN"
DECISIONS = ("new", "replay", "in_progress", "unknown", "conflict")


def store_from_env():
    """The deployment's store, under an idempotency key of its own."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(
            base.url, base.token, "%s:idempotency" % base.prefix
        )
    return access.FileStateStore(base.path + ".idempotency.json")


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _age_seconds(stamp: Optional[str]) -> Optional[float]:
    if not stamp:
        return None
    try:
        then = datetime.datetime.strptime(str(stamp), "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        try:
            then = datetime.datetime.strptime(str(stamp), "%Y-%m-%dT%H:%M:%SZ")
        except ValueError:
            return None
    then = then.replace(tzinfo=datetime.timezone.utc)
    return (datetime.datetime.now(datetime.timezone.utc) - then).total_seconds()


def expires_at(record: Optional[Dict[str, Any]]) -> Optional[str]:
    """When this key stops answering for this request, under a policy with a name.

    A record that never expires is a record nobody has decided about, so the window is
    a named policy rather than an implementation detail: `idempotency-key-ttl`, the
    retention above. After it, the same key and the same request are a new request.
    """
    if not record:
        return None
    age = _age_seconds(record.get("at"))
    if age is None:
        return None
    remaining = RETENTION_SECONDS - age
    if remaining <= 0:
        return None
    moment = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=remaining)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def key_digest(key: str) -> str:
    """The key itself is never stored: it is the caller's word, not our record."""
    return hashlib.sha256(str(key).encode("utf-8")).hexdigest()


def digest_of(*, tool: str, version: Optional[str], argv: Any, targets: Any,
              program: Optional[str], scope_mode: Optional[str],
              policy_sentence: Optional[str],
              package_sha256: Optional[str] = None) -> str:
    """What "the same request" means, as one hash a reader can recompute.

    Sorted and separators-fixed so two runs of the same request from two processes
    agree, and so a change of order in the caller's argument list is not a change
    of request. The targets are sorted for the same reason: a request that names
    two hosts is the same request whichever order it names them in.
    """
    material = {
        "tool": str(tool or ""),
        "version": str(version or ""),
        "argv": [str(part) for part in (argv or [])],
        "targets": sorted(str(target) for target in (targets or [])),
        "program": str(program or ""),
        "scope_mode": str(scope_mode or ""),
        "policy_sentence": str(policy_sentence or ""),
        "package_sha256": str(package_sha256 or ""),
    }
    blob = json.dumps(material, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _size(doc: Dict[str, Any]) -> int:
    return len(json.dumps(doc, ensure_ascii=False))


def _prune(doc: Dict[str, Any]) -> int:
    """Drop records past their retention, then the oldest until both caps hold."""
    entries = doc.get("entries") or []
    kept = []
    dropped = 0
    for entry in entries:
        age = _age_seconds(entry.get("updated_at") or entry.get("at"))
        if age is not None and age > RETENTION_SECONDS:
            dropped += 1
            continue
        kept.append(entry)
    while len(kept) > MAX_ENTRIES:
        kept.pop(0)
        dropped += 1
    while len(kept) > 1 and _size(dict(doc, entries=kept)) > MAX_BYTES:
        kept.pop(0)
        dropped += 1
    doc["entries"] = kept
    return dropped


class Idempotency:
    """The idempotency record, read and written through a state store."""

    def __init__(self, store=None):
        self.store = store if store is not None else store_from_env()

    # ------------------------------------------------------------ reading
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

    def _save(self, doc: Dict[str, Any]) -> bool:
        try:
            self.store.save_doc(doc)
            return True
        except Exception:  # noqa: BLE001 - a record that cannot be written is not a failed call
            return False

    def lookup(self, caller_id: str, key: str) -> Optional[Dict[str, Any]]:
        wanted = key_digest(key)
        for entry in self._load()["entries"]:
            if entry.get("key_sha256") == wanted and entry.get("caller_id") == caller_id:
                return entry
        return None

    def state_of(self, record: Optional[Dict[str, Any]]) -> Optional[str]:
        """The state a reader should act on, which is not always the stored one."""
        if not record:
            return None
        stored = str(record.get("state") or "")
        if stored in ("accepted", "running"):
            age = _age_seconds(record.get("updated_at") or record.get("at"))
            if age is None or age > STALE_SECONDS:
                return UNKNOWN
        return stored or UNKNOWN

    # ------------------------------------------------------------ writing
    def begin(self, *, caller_id: str, key: str, digest: str, tool: str,
              scan_id: str) -> Tuple[str, Dict[str, Any]]:
        """Claim this key for this request, or say what the key already answers.

        Returns one of DECISIONS with the record. `new` is the only decision that
        lets the caller start a run; every other one is an answer in itself.
        """
        doc = self._load()
        entry = None
        for row in doc["entries"]:
            if row.get("key_sha256") == key_digest(key) and row.get("caller_id") == caller_id:
                entry = row
                break
        if entry is None:
            record = {
                "key_sha256": key_digest(key),
                "caller_id": str(caller_id or ""),
                "digest": str(digest or ""),
                "tool": str(tool or ""),
                "scan_id": str(scan_id or ""),
                "run_id": None,
                "state": "accepted",
                "status": None,
                "verdict": None,
                "http_status": None,
                "at": _now(),
                "updated_at": _now(),
            }
            doc["entries"].append(record)
            dropped = _prune(doc)
            if dropped:
                doc["dropped"] = int(doc.get("dropped") or 0) + dropped
            self._save(doc)
            return "new", record
        state = self.state_of(entry)
        if str(entry.get("digest") or "") != str(digest or ""):
            return "conflict", entry
        if state in ("done", "failed"):
            return "replay", entry
        if state == UNKNOWN:
            return "unknown", entry
        return "in_progress", entry

    def start(self, *, caller_id: str, key: str) -> Optional[Dict[str, Any]]:
        """Mark the record `running`, at the point the tool is about to start.

        `accepted` and `running` are different facts and a reader acts differently on
        them: a record left `accepted` is a request that never reached a tool, and one
        left `running` is a process that started the work and died. Both read as UNKNOWN
        once they go stale, but which one it was is what tells a retry whether traffic
        may already have gone out - so the state is written where the fact happens, not
        only declared in this module's own docstring.
        """
        doc = self._load()
        wanted = key_digest(key)
        for row in doc["entries"]:
            if row.get("key_sha256") == wanted and row.get("caller_id") == caller_id:
                if str(row.get("state") or "") == "accepted":
                    row["state"] = "running"
                    row["started_at"] = _now()
                    row["updated_at"] = row["started_at"]
                    self._save(doc)
                return row
        return None

    def finish(self, *, caller_id: str, key: str, state: str,
               run_id: Optional[str] = None, status: Optional[str] = None,
               verdict: Optional[str] = None,
               http_status: Optional[int] = None) -> Optional[Dict[str, Any]]:
        """Record how the run behind this key ended. Never raises."""
        if state not in STORED_STATES:
            return None
        doc = self._load()
        wanted = key_digest(key)
        for row in doc["entries"]:
            if row.get("key_sha256") == wanted and row.get("caller_id") == caller_id:
                row["state"] = state
                row["updated_at"] = _now()
                if run_id is not None:
                    row["run_id"] = str(run_id)
                if status is not None:
                    row["status"] = str(status)
                if verdict is not None:
                    row["verdict"] = str(verdict)
                if http_status is not None:
                    row["http_status"] = int(http_status)
                self._save(doc)
                return row
        return None

    def entries(self, caller_id: Optional[str] = None, limit: int = 50) -> list:
        rows = [row for row in self._load()["entries"]
                if caller_id is None or row.get("caller_id") == caller_id]
        return rows[-limit:]
