# -*- coding: utf-8 -*-
"""What a finding is worth, in one of three words, each carrying its own evidence.

The defect this exists to stop: a finding that arrives with a confident sentence and
nothing behind it, or with a verdict word that means something different to the person
who wrote it. "Likely", "suspected", "probably vulnerable" and "confirmed" are not the
same claim, and a report that mixes them is one a program's triager has to re-derive
before it can be read at all.

Three words, and they are the whole vocabulary:

    confirmed         the evidence shows it. The record carries the evidence, the asset
                      it is on, and the reason the evidence settles it.
    not_confirmed     the check ran and the thing is not there, or the evidence does not
                      show it. Also carries evidence, asset and reason: "not confirmed"
                      is a claim about what was examined, not an absence of work.
    cannot_determine  the evidence does not decide it, and the record names what is
                      missing. This is not a failure and not a negative: it is the
                      honest third answer, and it is the one that stops a guess from
                      being sent as a conclusion.

A fourth word is refused rather than stored, because a verdict outside the three is a
claim nobody can compare with any other claim. The refusal names the word it was given
and the three it accepts.

Every verdict also carries the asset and the reason, and `check()` refuses a record
missing either. A verdict without an asset is about nothing in particular; a verdict
without a reason is a word.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

CONFIRMED = "confirmed"
NOT_CONFIRMED = "not_confirmed"
CANNOT_DETERMINE = "cannot_determine"

VERDICTS = (CONFIRMED, NOT_CONFIRMED, CANNOT_DETERMINE)

# The words a caller may type, mapped to the stored word. The owner's three, with the
# spellings a person actually writes: "not confirmed", "cannot determine", "can't
# determine". Anything else is refused by `verdict()`.
_WORDS = {
    "confirmed": CONFIRMED,
    "confirm": CONFIRMED,
    "not confirmed": NOT_CONFIRMED,
    "not_confirmed": NOT_CONFIRMED,
    "notconfirmed": NOT_CONFIRMED,
    "unconfirmed": NOT_CONFIRMED,
    "cannot determine": CANNOT_DETERMINE,
    "cannot_determine": CANNOT_DETERMINE,
    "cant determine": CANNOT_DETERMINE,
    "can't determine": CANNOT_DETERMINE,
    "undetermined": CANNOT_DETERMINE,
}

REQUIRED_FIELDS = ("verdict", "asset", "reason", "evidence")


class VerdictError(ValueError):
    """A verdict that is not one of the three, or that is missing what it must carry."""


def normalise(word: Any) -> str:
    """The stored word for a typed one, or a refusal naming both vocabularies."""
    text = str(word or "").strip().lower()
    if text in _WORDS:
        return _WORDS[text]
    raise VerdictError(
        "a finding's verdict is one of %s; %r is not one of them, and a fourth word is "
        "a claim no other record can be compared with"
        % (", ".join(VERDICTS), str(word or "")))


def verdict(word: Any, *, asset: str, reason: str, evidence: Any,
            **extra: Any) -> Dict[str, Any]:
    """One finding's verdict, with the three things it must carry.

    `evidence` is the record of what was seen: a request and response, a file and the
    bytes that matter in it, or a quote with its position. It is not a description of
    the evidence - a description is the claim again, in different words.
    """
    stored = normalise(word)
    asset_text = str(asset or "").strip()
    reason_text = str(reason or "").strip()
    if not asset_text:
        raise VerdictError("a verdict without an asset is about nothing in particular")
    if not reason_text:
        raise VerdictError("a verdict without a reason is a word")
    items = evidence if isinstance(evidence, (list, tuple)) else ([evidence] if evidence else [])
    if not items:
        raise VerdictError("a verdict without evidence is a claim with nothing behind it")
    out: Dict[str, Any] = {
        "verdict": stored,
        "asset": asset_text,
        "reason": reason_text,
        "evidence": [item for item in items if item not in (None, "", {})],
    }
    if not out["evidence"]:
        raise VerdictError("a verdict without evidence is a claim with nothing behind it")
    out.update(extra)
    return out


def problems(record: Dict[str, Any]) -> List[str]:
    """What this verdict record is missing, named in the order it matters."""
    out: List[str] = []
    if not isinstance(record, dict):
        return ["the verdict is not a record"]
    try:
        normalise(record.get("verdict"))
    except VerdictError as exc:
        out.append(str(exc))
    if not str(record.get("asset") or "").strip():
        out.append("the verdict does not name the asset it is about")
    if not str(record.get("reason") or "").strip():
        out.append("the verdict does not say why the evidence settles it")
    evidence = record.get("evidence")
    items = evidence if isinstance(evidence, (list, tuple)) else ([evidence] if evidence else [])
    if not [item for item in items if item not in (None, "", {})]:
        out.append("the verdict carries no evidence")
    return out


def check_findings(findings: Optional[Iterable[Any]]) -> List[str]:
    """Every finding's verdict, or the problems that stop the set being sendable.

    A finding is a mapping carrying its verdict under `verdict` - or, when the verdict
    is the whole finding, the finding itself. The problems are prefixed with the
    position so a reader can find the one that is wrong.
    """
    out: List[str] = []
    for index, finding in enumerate(findings or []):
        record = finding if isinstance(finding, dict) else {}
        row = record.get("verdict_record") if isinstance(record.get("verdict_record"), dict) else record
        for problem in problems(row):
            out.append("finding %d: %s" % (index + 1, problem))
    return out
