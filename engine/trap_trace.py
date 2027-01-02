# -*- coding: utf-8 -*-
"""The trace: what touched the trap, in what order, and what it was worth.

A touch on its own says almost nothing. A trap that fired tells you something
reached it; it does not tell you which step reached it, whether the target did it
or our own driver did, or what happened after. This module is the record that
answers those three questions, and the rules it holds are what make the record
readable a week later:

- **the order is the host's clock.** An event is ordered by a monotonic host
  reading, not by the wall clock inside the environment, because the environment
  is the thing under test and a clock it can set is not a clock we can trust. An
  event with only a wall clock is kept and marked unanchored.
- **the chain is what makes it tamper-evident.** Every event carries the hash of
  the event before it, so a removed or edited event is a broken link with a
  number, not a suspicion. `verify` names the first broken event.
- **a value is recorded as a fingerprint.** A canary value is the instrument; if
  the record carried it, the record would be a copy of the instrument. An HMAC
  under a key held elsewhere is enough to match a value later and useless to
  anyone holding only the record.
- **an unattributed touch never upgrades.** A touch whose actor is `unknown` is a
  signal to investigate. It is not evidence of a vulnerability and it does not
  reach a claim: the path has to be reproduced by our own driver, with no
  deception, before anything is said about it.

What this module is not: it does not decide that a finding is real. It produces
the trace a later step reads, and `outcome` says only whether that trace may be
carried forward at all.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
from typing import Any, Dict, List, Optional, Tuple

TRACE_VERSION = 1

SOURCES = ("trap", "egress", "driver", "verifier")
EVENT_KINDS = (
    "plant",
    "touch",
    "read",
    "write",
    "verify_accept",
    "verify_reject",
    "callback_in",
    "egress_out",
    "deny",
    "expire",
    "disarm",
    "control_run",
)
ACTORS = ("driver", "target", "unknown")

# A touch is recorded; these kinds are the effect that follows it. A trace with a
# touch and no effect is a path that started, not a path that arrived.
EFFECT_KINDS = ("write", "verify_accept", "callback_in", "egress_out")


class TraceError(RuntimeError):
    """The trace could not be read or written."""


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def _canonical(payload: Dict[str, Any]) -> bytes:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def digest(event: Dict[str, Any]) -> str:
    """The hash of one event, taken over everything it says except the hash itself."""
    body = {key: value for key, value in event.items() if key != "hash"}
    return hashlib.sha256(_canonical(body)).hexdigest()


def fingerprint(value: str, key: str) -> str:
    """A value recorded as something that can be matched and cannot be used.

    A digest of a secret is a verifier: anyone holding the record can test a guess
    against it. An HMAC under a key held elsewhere is the same match with the
    guess-space closed.
    """
    if not key:
        raise ValueError("a fingerprint needs a key that is not in the record")
    return hmac.new(str(key).encode("utf-8"), str(value).encode("utf-8"),
                    hashlib.sha256).hexdigest()


def record_value(value: str, key: str) -> Dict[str, Any]:
    """How a planted value is written down: a fingerprint and a length, never itself."""
    return {"fingerprint": fingerprint(value, key), "length": len(str(value))}


def envelope(*, trace_id: str, trap_id: str, hypothesis_id: str,
             environment: str, driver: str, scope_ref: str) -> Dict[str, Any]:
    """The fixed head of a trace: what it is about, and what it was run in."""
    if not all(str(part or "").strip() for part in
               (trace_id, trap_id, hypothesis_id, environment, driver, scope_ref)):
        raise ValueError("a trace envelope needs a trace, a trap, a hypothesis, an "
                         "environment, a driver and a scope")
    return {
        "type": "envelope",
        "trace_version": TRACE_VERSION,
        "trace_id": trace_id,
        "trap_id": trap_id,
        "hypothesis_id": hypothesis_id,
        "environment": environment,
        "driver": driver,
        "scope_ref": scope_ref,
        "started_at": _now(),
    }


def event(*, source: str, kind: str, actor: str = "unknown",
          request: Optional[Dict[str, Any]] = None,
          response: Optional[Dict[str, Any]] = None,
          effect: Optional[str] = None,
          correlation: Optional[Dict[str, Any]] = None,
          ts_host_ns: Optional[int] = None,
          ts_wall: Optional[str] = None) -> Dict[str, Any]:
    """One recorded step. Nothing here is optional in the sense of being assumed.

    An actor that is not named is `unknown`, and an event with no host reading is
    kept and marked unanchored rather than given a time it did not have.
    """
    if source not in SOURCES:
        raise ValueError("unknown event source: %r" % (source,))
    if kind not in EVENT_KINDS:
        raise ValueError("unknown event kind: %r" % (kind,))
    if actor not in ACTORS:
        raise ValueError("unknown actor: %r" % (actor,))
    return {
        "source": source,
        "kind": kind,
        "actor": actor,
        "request": request or {},
        "response": response or {},
        "effect": effect or "",
        "correlation": correlation or {},
        "ts_host_ns": ts_host_ns,
        "ts_wall": ts_wall or _now(),
    }


def write(path: str, head: Dict[str, Any]) -> None:
    """Start a trace file with its envelope. A second call refuses to overwrite one."""
    if os.path.exists(path) and os.path.getsize(path) > 0:
        raise TraceError("a trace already exists at %s; a trace is not rewritten" % path)
    if head.get("type") != "envelope":
        raise TraceError("a trace starts with an envelope, not an event")
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(head, ensure_ascii=False, sort_keys=False) + "\n")


def read(path: str) -> Tuple[Optional[Dict[str, Any]], List[Dict[str, Any]]]:
    """The envelope and the events, in the order they were written."""
    head: Optional[Dict[str, Any]] = None
    events: List[Dict[str, Any]] = []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    row = json.loads(line)
                except ValueError as exc:
                    raise TraceError("a trace line is not JSON: %s" % exc)
                if head is None:
                    head = row
                else:
                    events.append(row)
    except FileNotFoundError:
        raise TraceError("no trace at %s" % path)
    return head, events


def append(path: str, step: Dict[str, Any]) -> Dict[str, Any]:
    """Add one event, chained to the one before it.

    The sequence number and the previous hash are computed here, from the file, so
    a caller cannot write a link that does not exist.
    """
    head, events = read(path)
    if head is None or head.get("type") != "envelope":
        raise TraceError("the trace has no envelope; an event needs a head to belong to")
    previous = events[-1] if events else None
    row = dict(step)
    row["seq"] = int(previous["seq"]) + 1 if previous else 1
    row["prev_hash"] = previous["hash"] if previous else ""
    row["hash"] = digest(row)
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(json.dumps(row, ensure_ascii=False, sort_keys=False) + "\n")
    return row


def verify(path: str) -> Dict[str, Any]:
    """Whether the chain is intact, and the number of the first event that is not.

    A hash mismatch, a sequence that skips and a link that points nowhere are three
    different breakages and are reported apart, because they are repaired
    differently.
    """
    head, events = read(path)
    if head is None:
        return {"ok": False, "events": 0, "broken_at": None, "reason": "envelope_missing",
                "unanchored": []}
    if head.get("type") != "envelope" or not head.get("trace_version"):
        return {"ok": False, "events": len(events), "broken_at": None,
                "reason": "envelope_version_missing", "unanchored": []}

    unanchored: List[int] = []
    previous_hash = ""
    expected = 1
    for row in events:
        seq = row.get("seq")
        if seq != expected:
            return {"ok": False, "events": len(events), "broken_at": seq,
                    "reason": "sequence_gap", "unanchored": unanchored}
        if row.get("prev_hash") != previous_hash:
            return {"ok": False, "events": len(events), "broken_at": seq,
                    "reason": "chain_broken", "unanchored": unanchored}
        if row.get("hash") != digest(row):
            return {"ok": False, "events": len(events), "broken_at": seq,
                    "reason": "hash_mismatch", "unanchored": unanchored}
        if row.get("ts_host_ns") in (None, ""):
            unanchored.append(seq)
        previous_hash = row["hash"]
        expected += 1
    return {"ok": True, "events": len(events), "broken_at": None, "reason": "chain_ok",
            "unanchored": unanchored}


def outcome(path: str) -> Dict[str, Any]:
    """Whether this trace may be carried forward, and if not, what stops it.

    The answer is deliberately narrow: `upgradable` is the right to be worked on,
    not a finding. The four things that stop a trace are a broken chain, no touch,
    an unattributed touch, and no recorded effect.
    """
    check = verify(path)
    if not check["ok"]:
        return {"upgradable": False, "reason": "chain_broken", "chain_ok": False,
                "touches": 0, "detail": check["reason"]}
    _head, events = read(path)
    touches = [row for row in events if row.get("kind") == "touch"]
    if not touches:
        return {"upgradable": False, "reason": "no_touch", "chain_ok": True,
                "touches": 0, "detail": "nothing touched the trap"}
    if any(row.get("actor") == "unknown" for row in touches):
        return {"upgradable": False, "reason": "unattributed_touch", "chain_ok": True,
                "touches": len(touches),
                "detail": "a touch nobody is attributed to is a signal, not evidence"}
    if not any(row.get("kind") in EFFECT_KINDS for row in events):
        return {"upgradable": False, "reason": "no_effect_recorded", "chain_ok": True,
                "touches": len(touches),
                "detail": "the path started; nothing says it arrived"}
    return {"upgradable": True, "reason": "attributed_effect_recorded", "chain_ok": True,
            "touches": len(touches),
            "detail": "the trace may be worked on; it is not a finding"}
