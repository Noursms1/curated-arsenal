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

**Where it failed, beside the result.** One word cannot say why a check ended where it
did, and three different things collapse into it unless a second field carries the
difference: the vulnerability is not there; the evidence never arrived; the evidence
arrived and was read wrongly as to scope or impact. So every verdict carries a `place`:

    event          the event itself was not established - the check ran and the thing is
                   not there, or what would establish it never happened
    arrival        the evidence did not arrive, arrived late, or has a temporal gap
    understanding  the evidence arrived and its interpretation was ambiguous or wrong
    none           no failure: the evidence arrived, was understood, and settled it

More than one can hold at once, so `place` is the primary and `other_places` carries the
rest rather than compressing them into one word. A verdict with no place is refused, the
same way a verdict with a word outside the three is: "cannot determine" that does not say
where it failed is a shrug, and a finding refused for missing evidence must not read the
same as a finding judged absent.

The words here are Arsenal's and they are bound to the object: a vulnerability is
confirmed, not confirmed, or cannot determine. A claim in the Blackbox is supported, not
supported, or cannot determine, and this module does not serve it. The two vocabularies
are not unified and no shared word is added that would read as one verdict for both.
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

# The claim vocabulary, for a claim in the Blackbox. A different object, so a different
# set of words: a claim is supported or not supported, and the shared `cannot_determine`
# is the only word the two vocabularies have in common. Nothing here reads `supported` as
# `confirmed` or the other way round.
CLAIM_SUPPORTED = "supported"
CLAIM_NOT_SUPPORTED = "not_supported"
CLAIM_WORDS = (CLAIM_SUPPORTED, CLAIM_NOT_SUPPORTED, CANNOT_DETERMINE)

_CLAIM_ALIASES = {
    "supported": CLAIM_SUPPORTED,
    "support": CLAIM_SUPPORTED,
    "not supported": CLAIM_NOT_SUPPORTED,
    "not_supported": CLAIM_NOT_SUPPORTED,
    "unsupported": CLAIM_NOT_SUPPORTED,
}

REQUIRED_FIELDS = ("verdict", "asset", "reason", "evidence", "place")

# Where the check failed. A verdict without one is refused: the word alone cannot tell a
# vulnerability that is not there from evidence that never arrived from evidence that
# arrived and was read wrongly.
PLACE_EVENT = "event"
PLACE_ARRIVAL = "arrival"
PLACE_UNDERSTANDING = "understanding"
PLACE_NONE = "none"

PLACES = (PLACE_EVENT, PLACE_ARRIVAL, PLACE_UNDERSTANDING, PLACE_NONE)

# What a reader gets for a record written before this field existed. It is not `none`: a
# record that never said where it failed did not say nothing failed, and reading it as
# `none` would turn an unknown into a clean result.
PLACE_UNKNOWN = "unknown"

# The kind of record, carried on the record itself. A vocabulary in a docstring is a
# separation that holds until the record is stored: a reader holding a dict cannot tell a
# claim from a vulnerability by looking at `verdict`, so the record says which it is and
# the reader refuses a record whose type and words disagree.
RECORD_VULNERABILITY = "vulnerability"
RECORD_CLAIM = "claim"
RECORD_TYPES = (RECORD_VULNERABILITY, RECORD_CLAIM)

PLACE_WORDS = {
    PLACE_EVENT: "the event itself was not established",
    PLACE_ARRIVAL: "the evidence did not arrive, arrived late, or has a gap in time",
    PLACE_UNDERSTANDING: ("the evidence arrived and was read wrongly, as to its scope or "
                          "its impact"),
    PLACE_NONE: "no failure: the evidence arrived, was understood, and settled it",
}

# The typed words a person writes, mapped to the stored one.
_PLACE_ALIASES = {
    "event": PLACE_EVENT,
    "the event": PLACE_EVENT,
    "not established": PLACE_EVENT,
    "event_not_established": PLACE_EVENT,
    "arrival": PLACE_ARRIVAL,
    "evidence": PLACE_ARRIVAL,
    "evidence not arrived": PLACE_ARRIVAL,
    "late": PLACE_ARRIVAL,
    "gap": PLACE_ARRIVAL,
    "understanding": PLACE_UNDERSTANDING,
    "interpretation": PLACE_UNDERSTANDING,
    "scope": PLACE_UNDERSTANDING,
    "impact": PLACE_UNDERSTANDING,
    "none": PLACE_NONE,
    "no failure": PLACE_NONE,
    "no_failure": PLACE_NONE,
}

# The verdict each place belongs with. `confirmed` means the thing is there, so it cannot
# carry a failure; the other two cannot claim `none`, which would say nothing failed while
# the verdict says the evidence did not settle it.
_PLACE_FITS = {
    CONFIRMED: (PLACE_NONE,),
    NOT_CONFIRMED: (PLACE_EVENT, PLACE_ARRIVAL, PLACE_UNDERSTANDING),
    CANNOT_DETERMINE: (PLACE_EVENT, PLACE_ARRIVAL, PLACE_UNDERSTANDING),
    CLAIM_SUPPORTED: (PLACE_NONE,),
    CLAIM_NOT_SUPPORTED: (PLACE_EVENT, PLACE_ARRIVAL, PLACE_UNDERSTANDING),
}


class VerdictError(ValueError):
    """A verdict that is not one of the three, or that is missing what it must carry."""


def normalise(word: Any) -> str:
    """The stored word for a typed one, or a refusal naming both vocabularies."""
    text = str(word or "").strip().lower()
    if text in _WORDS:
        return _WORDS[text]
    if text in _CLAIM_ALIASES.values() or text in CLAIM_WORDS:
        raise VerdictError(
            "%r is the claim vocabulary; a vulnerability is one of %s, and the two are "
            "not unified" % (str(word or ""), ", ".join(VERDICTS)))
    raise VerdictError(
        "a finding's verdict is one of %s; %r is not one of them, and a fourth word is "
        "a claim no other record can be compared with"
        % (", ".join(VERDICTS), str(word or "")))


def normalise_place(place: Any) -> str:
    """The stored place for a typed one, or a refusal naming the four."""
    text = str(place or "").strip().lower()
    if text in _PLACE_ALIASES:
        return _PLACE_ALIASES[text]
    if text in PLACES:
        return text
    raise VerdictError(
        "a verdict carries the place it failed, one of %s; %r is not one of them"
        % (", ".join(PLACES), str(place or "")))


def place_of(record: Dict[str, Any]) -> str:
    """Where this record failed, or `unknown` when it never said.

    A record written before the field existed reads as `unknown`, never as `none`: the
    absence of a place is the absence of an answer, and a clean result is an answer.
    """
    stored = str((record or {}).get("place") or "").strip().lower()
    return stored if stored else PLACE_UNKNOWN


def reading(record: Dict[str, Any], *, claim: bool = False) -> str:
    """The verdict and its place in one sentence, so the two are never collapsed.

    A finding refused for missing evidence and a finding judged absent are different
    results with different next steps, and this is the sentence that says which one a
    record is. It refuses to print without both.
    """
    problems_here = problems(record, claim=claim)
    if problems_here:
        raise VerdictError("; ".join(problems_here))
    word = normalise_claim(record.get("verdict")) if claim else normalise(record.get("verdict"))
    place = normalise_place(record.get("place"))
    others = [normalise_place(item) for item in record.get("other_places") or []]
    sentence = "%s: %s" % (word, PLACE_WORDS[place])
    if others:
        sentence += "; also %s" % "; ".join(PLACE_WORDS[item] for item in others)
    return sentence


def verdict(word: Any, *, asset: str, reason: str, evidence: Any, place: Any,
            other_places: Any = None, **extra: Any) -> Dict[str, Any]:
    """One finding's verdict, with the three things it must carry.

    `evidence` is the record of what was seen: a request and response, a file and the
    bytes that matter in it, or a quote with its position. It is not a description of
    the evidence - a description is the claim again, in different words.
    """
    return verdict_record(normalise(word), record_type=RECORD_VULNERABILITY,
                          asset=asset, reason=reason, evidence=evidence,
                          place=place, other_places=other_places, **extra)


def verdict_record(stored: str, *, record_type: str, asset: str, reason: str,
                   evidence: Any, place: Any, other_places: Any = None,
                   **extra: Any) -> Dict[str, Any]:
    """The record, once the word is settled: the fields, the place, and the fit between them."""
    stored_place = normalise_place(place)
    if stored_place not in _PLACE_FITS[stored]:
        raise VerdictError(
            "a %s verdict cannot carry the place %r: %s"
            % (stored, stored_place,
               "the thing is there, so no step failed"
               if stored in (CONFIRMED, CLAIM_SUPPORTED)
               else "the evidence did not settle it, so the failure has to be named"))
    asset_text = str(asset or "").strip()
    reason_text = str(reason or "").strip()
    if not asset_text:
        raise VerdictError("a verdict without an asset is about nothing in particular")
    if not reason_text:
        raise VerdictError("a verdict without a reason is a word")
    items = evidence if isinstance(evidence, (list, tuple)) else ([evidence] if evidence else [])
    if not items:
        raise VerdictError("a verdict without evidence is a claim with nothing behind it")
    rest = [normalise_place(item) for item in (other_places or [])]
    if stored_place in rest:
        raise VerdictError("the primary place %r is repeated in other_places" % stored_place)
    out: Dict[str, Any] = {
        # The kind of record, first: a reader holding this dict knows what it is holding
        # before it reads a word of it.
        "record_type": record_type,
        "verdict": stored,
        "asset": asset_text,
        "reason": reason_text,
        "evidence": [item for item in items if item not in (None, "", {})],
        "place": stored_place,
        "other_places": rest,
    }
    if not out["evidence"]:
        raise VerdictError("a verdict without evidence is a claim with nothing behind it")
    out.update(extra)
    return out


def problems(record: Dict[str, Any], *, claim: bool = False) -> List[str]:
    """What this verdict record is missing, named in the order it matters.

    `claim=True` checks the record against the claim vocabulary instead of the
    vulnerability one, because the object decides the words: a claim is supported or not
    supported, and reading it as a vulnerability would refuse a correct record.
    """
    out: List[str] = []
    if not isinstance(record, dict):
        return ["the verdict is not a record"]
    reader = normalise_claim if claim else normalise
    expected_type = RECORD_CLAIM if claim else RECORD_VULNERABILITY
    stored_type = str(record.get("record_type") or "").strip().lower()
    if not stored_type:
        out.append("the record does not say what kind of record it is (%s or %s)"
                   % (RECORD_VULNERABILITY, RECORD_CLAIM))
    elif stored_type != expected_type:
        out.append("the record says it is a %r record and it is being read as a %r one"
                   % (stored_type, expected_type))
    word = str(record.get("verdict") or "").strip().lower()
    other_vocabulary = (CLAIM_WORDS if not claim else VERDICTS)
    if word in other_vocabulary and word not in (CLAIM_WORDS if claim else VERDICTS):
        out.append(
            "a %r record carries %r, which is the %s vocabulary: the kind of record decides "
            "the words it may carry"
            % (expected_type, word, "claim" if not claim else "vulnerability"))
    try:
        reader(record.get("verdict"))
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
    try:
        stored_place = normalise_place(record.get("place"))
    except VerdictError as exc:
        out.append(str(exc))
    else:
        try:
            stored_word = reader(record.get("verdict"))
        except VerdictError:
            stored_word = None
        if stored_word and stored_place not in _PLACE_FITS[stored_word]:
            out.append("a %s verdict cannot carry the place %r"
                       % (stored_word, stored_place))
        for item in record.get("other_places") or []:
            try:
                normalise_place(item)
            except VerdictError as exc:
                out.append(str(exc))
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


def normalise_claim(word: Any) -> str:
    """The stored word for a claim, or a refusal naming the claim vocabulary."""
    text = str(word or "").strip().lower()
    if text in _CLAIM_ALIASES:
        return _CLAIM_ALIASES[text]
    if text in CLAIM_WORDS:
        return text
    if text in _WORDS.values():
        raise VerdictError(
            "%r is the vulnerability vocabulary; a claim in the Blackbox is one of %s"
            % (str(word or ""), ", ".join(CLAIM_WORDS)))
    raise VerdictError(
        "a claim's word is one of %s; %r is not one of them"
        % (", ".join(CLAIM_WORDS), str(word or "")))


def claim(word: Any, *, asset: str, reason: str, evidence: Any, place: Any,
          other_places: Any = None, **extra: Any) -> Dict[str, Any]:
    """One claim's word, with the same place-of-failure field the vulnerability carries.

    Same shape, different vocabulary: the object decides the words. `supported` cannot
    carry a failure, and a claim that is not supported has to name where it failed.
    """
    stored = normalise_claim(word)
    stored_place = normalise_place(place)
    if stored_place not in _PLACE_FITS[stored]:
        raise VerdictError(
            "a %s claim cannot carry the place %r: %s"
            % (stored, stored_place,
               "the claim is supported, so no step failed" if stored == CLAIM_SUPPORTED
               else "the claim is not supported, so the failure has to be named"))
    return verdict_record(stored, record_type=RECORD_CLAIM, asset=asset, reason=reason,
                          evidence=evidence, place=stored_place,
                          other_places=other_places, **extra)


def pair(vulnerability: Optional[Dict[str, Any]] = None,
         claim_record: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """A claim and a vulnerability beside each other, never one word for both.

    The two objects answer different questions and can disagree: a claim can be supported
    while no vulnerability is confirmed, and a vulnerability can be confirmed while the
    broader claim is not supported. Each keeps its own word and its own place, so a reader
    cannot take one for the other.
    """
    out: Dict[str, Any] = {}
    if vulnerability is not None:
        out["vulnerability"] = vulnerability
    if claim_record is not None:
        out["claim"] = claim_record
    return out


def pair_problems(record: Dict[str, Any]) -> List[str]:
    """What is wrong with a claim/vulnerability pair, each object checked in its own words."""
    out: List[str] = []
    vulnerability = (record or {}).get("vulnerability")
    if vulnerability is not None:
        for problem in problems(vulnerability):
            out.append("vulnerability: %s" % problem)
    claim_record = (record or {}).get("claim")
    if claim_record is not None:
        for problem in problems(claim_record, claim=True):
            out.append("claim: %s" % problem)
    return out


def tally(records: Any, *, claim: bool = False) -> Dict[str, Any]:
    """How many records sit in each place, with the unknowns counted beside them.

    `unknown` is not a fifth place: it is the absence of an answer, and it is reported on
    its own line so it is never read as `none`. `counted` is the four places together and
    `total` is every record handed in, so the two denominators are visible rather than
    folded into one.
    """
    counts = {place: 0 for place in PLACES}
    unknown = 0
    for record in records or []:
        place = place_of(record)
        if place in counts:
            counts[place] += 1
        else:
            unknown += 1
    out: Dict[str, Any] = dict(counts)
    out["unknown"] = unknown
    out["counted"] = sum(counts.values())
    out["total"] = out["counted"] + unknown
    out["record_type"] = RECORD_CLAIM if claim else RECORD_VULNERABILITY
    return out
