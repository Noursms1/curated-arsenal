# -*- coding: utf-8 -*-
"""What the record has to say about AI assistance, in the run record itself.

Intigriti permits AI-assisted work on two conditions that are about the
submission rather than the tool: the researcher discloses when and how AI was
used, and the researcher attests that the finding is one they directly
discovered, tested and understood. Their penalty for output that looks
unverified is discretionary, so a run that cannot show those answers has
nothing to point at when the submission is questioned. That is why the answers
live here, in the run record, and not in a log line that is dropped when the
process ends.

The block is one shape on both platforms:

    {"used": true,
     "when": "2026-12-22T09:10:00Z",
     "how": "the model proposed payload variants; each was sent and read by hand",
     "validated_by": "nour",
     "attestation": {"by": "nour", "directly_discovered": true,
                     "tested": true, "understood": true}}

`used: false` is a statement, not an omission: a record that says no AI was
used answers a disclosure condition, and a record that says nothing does not.
That difference is the whole reason this module has a `problems` function
instead of trusting a dict's shape.
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

ATTESTATION_FIELDS = ("directly_discovered", "tested", "understood")


class AiRecordError(ValueError):
    """An AI record this build cannot keep, with the reason it names."""


def _text(value: Any) -> Optional[str]:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def record(*, used: Any, when: Any = None, how: Any = None,
           attestation: Optional[Dict[str, Any]] = None,
           validated_by: Any = None) -> Dict[str, Any]:
    """The block a run carries, or a refusal to build a contradictory one.

    A record that says no AI was used and then names a time, a method or an
    attestation is two statements that cannot both be true, and guessing which
    one the caller meant would put a claim in the record that nobody made.
    """
    if not isinstance(used, bool):
        raise AiRecordError("the AI record has to say whether AI was used, in so many "
                            "words: True or False, not %r" % (used,))
    block: Dict[str, Any] = {
        "used": used,
        "when": _text(when),
        "how": _text(how),
        "validated_by": _text(validated_by),
        "attestation": None,
    }
    if attestation is not None:
        if not isinstance(attestation, dict):
            raise AiRecordError("the attestation has to be an object")
        kept = {"by": _text(attestation.get("by"))}
        for field in ATTESTATION_FIELDS:
            value = attestation.get(field)
            if value is not None and not isinstance(value, bool):
                raise AiRecordError("attestation.%s must be a boolean" % field)
            kept[field] = value if isinstance(value, bool) else None
        block["attestation"] = kept
    if not used and (block["when"] or block["how"] or block["attestation"]
                     or block["validated_by"]):
        raise AiRecordError("the record says no AI was used and then describes its use")
    return block


def problems(block: Any) -> List[str]:
    """What this block is missing, in the names a refusal can print.

    A block that is absent is not a block that says no AI was used, so an
    absent block is reported as `ai` rather than as an empty list.
    """
    if not isinstance(block, dict):
        return ["ai"]
    used = block.get("used")
    if not isinstance(used, bool):
        return ["ai.used"]
    if not used:
        return []
    missing: List[str] = []
    if not _text(block.get("when")):
        missing.append("ai.when")
    if not _text(block.get("how")):
        missing.append("ai.how")
    attestation = block.get("attestation")
    if not isinstance(attestation, dict):
        missing.append("ai.attestation")
        return missing
    if not _text(attestation.get("by")):
        missing.append("ai.attestation.by")
    for field in ATTESTATION_FIELDS:
        if attestation.get(field) is not True:
            missing.append("ai.attestation.%s" % field)
    return missing


def sentence(block: Any) -> str:
    """One line a reader can act on, built from the block itself."""
    missing = problems(block)
    if not missing:
        if isinstance(block, dict) and block.get("used"):
            return ("Recorded: AI was used, when and how is in the record, and the "
                    "researcher attested that the finding was directly discovered, "
                    "tested and understood.")
        return "Recorded: no AI was used on this run, and the record says so."
    return "Incomplete: the AI record is missing %s." % ", ".join(missing)
