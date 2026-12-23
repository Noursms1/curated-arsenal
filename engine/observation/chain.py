# -*- coding: utf-8 -*-
"""An audit chain that is worth something, which a list of hashes on its own is not.

A chain of hashes over records proves one thing: no record was changed without
changing every record after it. That is not the same as proving nothing was
changed, because whoever can write the database can also recompute the chain.
The claim "the record is intact" then rests on the writer's honesty, which is
the thing the record was supposed to replace.

So an entry carries four things:

    seq           its position, so a removed entry is a gap rather than a shorter
                  story
    payload_hash  the canonical hash of what the entry says
    prev          the hash of the entry before it
    anchor        a signature over the entry's hash, or an explicit record that
                  there is none

An unanchored chain says so in every entry. It is not silently presented as
proof: ``verify`` reports ``unanchored`` as a problem, and a reader can see which
chain was signed and which was not. ``anchor_file`` writes the head hash
somewhere the database writer does not control, which is the cheap external
anchor for a deployment without a key.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any, Dict, Iterable, List, Optional

from engine.observation import canonical

ENTRY_SCHEMA = "arsenal-audit-entry/1"
GENESIS = "sha256:" + ("0" * 64)

UNANCHORED = "unanchored"
SIGNED = "signed"


class ChainError(ValueError):
    """The chain cannot be built as asked."""


def _payload_hash(payload: Any) -> str:
    return canonical.digest(payload)


def _entry_hash(seq: int, payload_hash: str, prev: str, at: str) -> str:
    return canonical.digest({"seq": seq, "payload_hash": payload_hash,
                             "prev": prev, "at": at})


def _sign(key: bytes, value: str) -> str:
    return hmac.new(key, value.encode("utf-8"), hashlib.sha256).hexdigest()


def append(chain: List[Dict[str, Any]], payload: Dict[str, Any], *, at: str,
           key: Optional[bytes] = None, key_id: str = "arsenal-audit") -> Dict[str, Any]:
    """One entry, appended, with its position and its anchor."""
    chain = chain if chain is not None else []
    seq = (chain[-1]["seq"] + 1) if chain else 1
    prev = chain[-1]["hash"] if chain else GENESIS
    payload_hash = _payload_hash(payload)
    value = _entry_hash(seq, payload_hash, prev, at)
    entry = {
        "schema": ENTRY_SCHEMA,
        "seq": seq,
        "at": at,
        "payload": dict(payload),
        "payload_hash": payload_hash,
        "prev": prev,
        "hash": value,
    }
    if key:
        entry["anchor"] = {"kind": "hmac-sha256", "key_id": key_id,
                           "signature": _sign(key, value), "state": SIGNED}
    else:
        entry["anchor"] = {"kind": "none", "state": UNANCHORED,
                           "sentence": "no key was available, so this entry is not anchored"}
    chain.append(entry)
    return entry


def head(chain: List[Dict[str, Any]]) -> str:
    return chain[-1]["hash"] if chain else GENESIS


def verify(chain: List[Dict[str, Any]], key: Optional[bytes] = None) -> List[str]:
    """Everything wrong with this chain, including that it is not anchored."""
    problems: List[str] = []
    if not isinstance(chain, list):
        return ["a chain is a list of entries"]
    previous = GENESIS
    for index, entry in enumerate(chain, start=1):
        if not isinstance(entry, dict) or entry.get("schema") != ENTRY_SCHEMA:
            problems.append("entry %d is not an audit entry" % index)
            continue
        if entry.get("seq") != index:
            problems.append("entry %d carries seq %r: a removed entry is a gap"
                            % (index, entry.get("seq")))
        if entry.get("prev") != previous:
            problems.append("entry %d does not link the entry before it" % index)
        if entry.get("payload_hash") != _payload_hash(entry.get("payload")):
            problems.append("entry %d's payload hash does not cover its payload" % index)
        expected = _entry_hash(entry.get("seq"), entry.get("payload_hash"),
                               entry.get("prev"), entry.get("at"))
        if entry.get("hash") != expected:
            problems.append("entry %d's hash does not cover its own fields" % index)
        anchor = entry.get("anchor") or {}
        if anchor.get("state") != SIGNED:
            problems.append("entry %d is unanchored: a chain alone is not proof" % index)
        elif key is None:
            problems.append("entry %d is anchored and no key was given to check it" % index)
        elif not hmac.compare_digest(anchor.get("signature") or "", _sign(key, expected)):
            problems.append("entry %d's anchor does not match its hash" % index)
        previous = entry.get("hash")
    return problems


def anchor_file(chain: List[Dict[str, Any]], path: str, key: Optional[bytes] = None) -> str:
    """Write the head hash somewhere the database writer does not control."""
    value = head(chain)
    record = {"head": value, "entries": len(chain), "at": _now()}
    if key:
        record["signature"] = _sign(key, value)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(record, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return value


def verify_anchor(chain: List[Dict[str, Any]], path: str,
                  key: Optional[bytes] = None) -> List[str]:
    """Compare the chain with the anchor written outside it."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            record = json.load(handle)
    except (OSError, ValueError) as exc:
        return ["the anchor could not be read: %s" % exc]
    problems = []
    if record.get("head") != head(chain):
        problems.append("the chain's head is not the head the anchor recorded")
    if key and record.get("signature") != _sign(key, str(record.get("head"))):
        problems.append("the anchor's signature does not cover its head")
    return problems


def _now() -> str:
    import datetime

    return datetime.datetime.now(datetime.timezone.utc).isoformat(
        timespec="seconds").replace("+00:00", "Z")
