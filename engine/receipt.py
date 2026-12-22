# -*- coding: utf-8 -*-
"""A receipt for files that changed hands, and the states it may never confuse.

The pilot hands files over person to person, after a case is accepted and the right to hand
them over is confirmed in writing. A receipt is what the customer gets back: the record of
what arrived. It is produced here, and nothing about it is automatic.

Three states, and confusing them is the defect this module exists against:

``received``
    These bytes arrived at this time, and these are their hashes. Nothing else is claimed.
    A receipt is issued in this state and only in this state.
``accepted_for_review``
    A person has decided the files are complete and processable and that the terms are met.
    It is a decision, so it carries who made it and when.
``verified``
    Not a state of a receipt, and the word is not used on one. Verification is a later
    judgement about specific items inside a pack; a receipt that said it had pre-judged the
    work would be the first untrue thing in the case. ``accept()`` refuses it as a state and
    the rendered receipt never contains the word.

Two rules ride with the states:

* **Authorisation is attested, never established.** The receipt records what the customer
  says their right to hand the files over rests on, tagged ``client_attested`` with
  ``checked: false``. A person may check it later; this module never does.
* **A quoted hash that does not match is ``cannot_determine`` at intake.** If the customer
  quoted a hash for a file and the bytes that arrived hash to something else - or a file
  they named never arrived - the case is ``cannot_determine`` before any pack work starts,
  and ``accept()`` refuses it.
"""
from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

STATE_RECEIVED = "received"
STATE_ACCEPTED = "accepted_for_review"
STATES = (STATE_RECEIVED, STATE_ACCEPTED)

# The word a receipt may not use about itself. It is here so a test can assert its absence
# rather than a reviewer remembering.
NOT_A_RECEIPT_STATE = "verified"

CLIENT_ATTESTED = "client_attested"

HASH_MATCHES = "matches"
HASH_NOT_QUOTED = "not_quoted"
HASH_CANNOT_DETERMINE = "cannot_determine"

NEXT_SENTENCE = (
    "received is what this receipt says: these bytes arrived, and these are their hashes. "
    "accepted_for_review is a decision a person makes afterwards, and it is recorded with "
    "who made it. Nothing here says the evidence is true, that the build is the vendor's "
    "published build, or that any claim in it will hold."
)


class ReceiptError(Exception):
    """A refusal, with the reason a person needs to act on."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _iso(moment: Optional[float] = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if moment is None else moment))


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def manifest_hash(files: Iterable[Dict[str, Any]]) -> str:
    """One hash over the whole package: every file's hash, size and name, in a fixed order.

    Order-independent on purpose: two people listing the same files in a different order
    must get the same manifest hash, or the number is a record of a directory listing rather
    than of the package.
    """
    lines = sorted("%s  %d  %s" % (entry["sha256"], entry["bytes"], entry["name"])
                   for entry in files)
    return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()


def _entries(files: Iterable[Any]) -> List[Dict[str, Any]]:
    entries = []
    for item in files:
        if isinstance(item, dict):
            name, data = item.get("name"), item.get("data")
        else:
            name, data = item
        if not isinstance(data, (bytes, bytearray)):
            raise ReceiptError("file_unreadable", "A file was given without its bytes: %r" % (name,))
        entries.append({
            "name": str(name or "").strip() or "unnamed",
            "bytes": len(data),
            "sha256": _sha256(bytes(data)),
        })
    if not entries:
        raise ReceiptError("no_files", "A receipt needs at least one file that arrived.")
    return entries


def check_quoted(files: List[Dict[str, Any]],
                 quoted: Optional[Dict[str, str]]) -> Dict[str, Any]:
    """Compare the hashes the customer quoted with the bytes that arrived.

    A difference - or a file the customer named that never arrived - is
    ``cannot_determine``: the case cannot be worked on until a person has settled which file
    is which. Quoting nothing is not a difference; it is recorded as nothing to check.
    """
    if not quoted:
        return {"result": HASH_NOT_QUOTED, "differences": [], "checked": False}
    differences = []
    arrived = {entry["name"]: entry["sha256"] for entry in files}
    for name, claimed in sorted(quoted.items()):
        wanted = str(claimed or "").strip().lower()
        actual = arrived.get(name)
        if actual is None:
            differences.append({"name": name, "quoted": wanted, "arrived": None,
                                "why": "named by the customer and not received"})
        elif wanted and wanted != actual:
            differences.append({"name": name, "quoted": wanted, "arrived": actual,
                                "why": "the bytes that arrived hash to a different value"})
    return {
        "result": HASH_CANNOT_DETERMINE if differences else HASH_MATCHES,
        "differences": differences,
        "checked": True,
    }


def build(case_id: str, files: Iterable[Any], *, received_at: Optional[float] = None,
          authorisation_claim: str = "", quoted: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """A receipt in the `received` state: what arrived, when, and with which hashes."""
    case = str(case_id or "").strip()
    if not case:
        raise ReceiptError("case_required", "A receipt belongs to a case; none was given.")
    entries = _entries(files)
    moment = time.time() if received_at is None else received_at
    return {
        "case_id": case,
        "state": STATE_RECEIVED,
        "received_at": _iso(moment),
        "files": entries,
        "file_count": len(entries),
        "total_bytes": sum(entry["bytes"] for entry in entries),
        "manifest_sha256": manifest_hash(entries),
        "authorisation": {
            "basis": CLIENT_ATTESTED,
            "claimed": str(authorisation_claim or "").strip(),
            "checked": False,
        },
        "hash_check": check_quoted(entries, quoted),
        "next": NEXT_SENTENCE,
    }


def accept(receipt: Dict[str, Any], *, by: str, note: str = "",
           now: Optional[float] = None) -> Dict[str, Any]:
    """Move a receipt to `accepted_for_review`, as a decision with a name on it.

    Refused when the customer's quoted hashes do not match what arrived: that case is
    cannot_determine, and accepting it would bury the difference under a later state.
    """
    if not str(by or "").strip():
        raise ReceiptError("acceptance_needs_a_person",
                           "Acceptance is a decision, so it carries who made it.")
    current = receipt.get("state")
    if current == NOT_A_RECEIPT_STATE or current not in STATES:
        raise ReceiptError("unknown_state",
                           "%r is not a receipt state. A receipt is received, and may later be "
                           "accepted_for_review." % (current,))
    if (receipt.get("hash_check") or {}).get("result") == HASH_CANNOT_DETERMINE:
        raise ReceiptError(
            "cannot_determine",
            "A hash the customer quoted does not match what arrived, so the case is "
            "cannot_determine and is not accepted until a person has settled it.",
        )
    accepted = dict(receipt)
    accepted["state"] = STATE_ACCEPTED
    accepted["acceptance"] = {
        "by": str(by).strip(),
        "at": _iso(now),
        "note": str(note or "").strip(),
    }
    return accepted


def render_markdown(receipt: Dict[str, Any]) -> str:
    """The receipt as a person reads it, and as the customer can keep it."""
    authorisation = receipt.get("authorisation") or {}
    check = receipt.get("hash_check") or {}
    lines = [
        "# Receipt for case %s" % receipt.get("case_id", ""),
        "",
        "State: `%s`" % receipt.get("state", ""),
        "Received: %s" % receipt.get("received_at", ""),
        "",
        "## Files, as they arrived",
        "",
        "| name, as sent | bytes | SHA-256 |",
        "| --- | --- | --- |",
    ]
    for entry in receipt.get("files") or []:
        lines.append("| `%s` | %d | `%s` |" % (entry["name"], entry["bytes"], entry["sha256"]))
    lines += [
        "",
        "Manifest SHA-256 over every file above: `%s`" % receipt.get("manifest_sha256", ""),
        "",
        "## Authorisation",
        "",
        "Recorded as `%s`%s. Not checked: the right to hand these files over is the "
        "customer's statement at this point, and a person settles it before the work starts."
        % (authorisation.get("basis", CLIENT_ATTESTED),
           (" (claimed: %s)" % authorisation["claimed"]) if authorisation.get("claimed") else ""),
        "",
        "## The hashes the customer quoted",
        "",
    ]
    if check.get("result") == HASH_NOT_QUOTED:
        lines.append("None were quoted, so there was nothing to compare. The hashes above are "
                     "what arrived.")
    elif check.get("result") == HASH_MATCHES:
        lines.append("Every quoted hash matches the bytes that arrived.")
    else:
        lines.append("**cannot_determine.** These do not match what arrived, so the case waits "
                     "for a person:")
        lines.append("")
        lines.append("| name | quoted | arrived | why |")
        lines.append("| --- | --- | --- | --- |")
        for difference in check.get("differences") or []:
            lines.append("| `%s` | `%s` | `%s` | %s |"
                         % (difference.get("name"), difference.get("quoted") or "-",
                            difference.get("arrived") or "-", difference.get("why") or ""))
    acceptance = receipt.get("acceptance")
    if acceptance:
        lines += [
            "",
            "## Accepted for review",
            "",
            "%s, %s%s" % (acceptance.get("by"), acceptance.get("at"),
                          (": " + acceptance["note"]) if acceptance.get("note") else ""),
        ]
    lines += ["", "## What this receipt does not say", "", receipt.get("next", NEXT_SENTENCE), ""]
    return "\n".join(lines)
