# -*- coding: utf-8 -*-
"""Whether the program would accept a finding, kept beside what the finding is worth.

Two questions, and folding one into the other is the defect this module exists
against:

    is the claim true?              -> the verdict, engine.observation.claims
    would the program accept it?    -> admissibility, here

A target outside the program's scope, or a class its policy excludes, does not
contradict that a vulnerability is real. It means the program will not take it.
Recording that as ``not_supported`` tells a researcher his real finding was
disproved because the program would not accept it, which is untrue and is the
sentence that loses the customer.

So admissibility has its own states and its own named reasons, and exactly one
route into the verdict: a claim that is ineligible or refused cannot be
``supported`` by this loop, because the loop should not have run it. ``beside()``
is the only place the two records meet, and it refuses to build a record where an
inadmissible claim has been called not_supported.
"""

from __future__ import annotations

from typing import Any, Dict, Optional

from engine.observation import reasons

SCHEMA = "arsenal-admissibility/1"

ELIGIBLE = "eligible"
INELIGIBLE = "ineligible"
REFUSED = "refused"
NOT_ASSESSED = "not_assessed"
STATES = (ELIGIBLE, INELIGIBLE, REFUSED, NOT_ASSESSED)

BLOCKING = (INELIGIBLE, REFUSED)


class AdmissibilityIsNotVerdict(ValueError):
    """The record tried to make admissibility decide the truth of the claim."""


def _record(state: str, *, reason: Optional[str] = None,
            basis: Optional[Dict[str, Any]] = None,
            rule: Optional[str] = None, quote: Optional[str] = None,
            section: Optional[str] = None, class_id: Optional[str] = None,
            detail: Optional[str] = None) -> Dict[str, Any]:
    if state not in STATES:
        raise ValueError("unknown admissibility state: %r" % (state,))
    if reason is not None and not reasons.known(reason):
        raise ValueError("unknown refusal reason: %r" % (reason,))
    return {
        "schema": SCHEMA,
        "state": state,
        "reason": reason,
        "sentence": reasons.sentence(reason) if reason else None,
        "basis": dict(basis or {}),
        "rule": rule,
        "quote": quote,
        "section": section,
        "class_id": class_id,
        "detail": detail,
    }


def eligible(**basis: Any) -> Dict[str, Any]:
    """The program's rules allow this claim to be worked. Not a statement about it."""
    return _record(ELIGIBLE, basis=basis)


def ineligible(reason: str, *, rule: Optional[str] = None,
               quote: Optional[str] = None, section: Optional[str] = None,
               class_id: Optional[str] = None,
               detail: Optional[str] = None) -> Dict[str, Any]:
    """The program would not accept this finding. It says nothing about whether it is real."""
    return _record(INELIGIBLE, reason=reason, rule=rule, quote=quote,
                   section=section, class_id=class_id, detail=detail)


def refused(reason: str, *, detail: Optional[str] = None) -> Dict[str, Any]:
    """This loop would not run it, and the reason is named."""
    return _record(REFUSED, reason=reason, detail=detail)


def not_assessed() -> Dict[str, Any]:
    return _record(NOT_ASSESSED)


def is_blocking(record: Dict[str, Any]) -> bool:
    return record.get("state") in BLOCKING


def explain(record: Dict[str, Any]) -> str:
    """One sentence for the researcher: the state, the reason, and the program's own words."""
    state = record.get("state") or NOT_ASSESSED
    if state == ELIGIBLE:
        return "eligible: the program's rules allow this claim to be worked"
    if state == NOT_ASSESSED:
        return "not assessed: nothing has read the program's rules for this claim yet"
    text = "%s: %s" % (state, reasons.sentence(record.get("reason")))
    if record.get("quote"):
        text += ' The policy says: "%s"' % record["quote"]
    elif record.get("detail"):
        text += " (%s)" % record["detail"]
    return text


def beside(verdict: Dict[str, Any], admissibility: Dict[str, Any]) -> Dict[str, Any]:
    """The two records, side by side, with the one forbidden combination refused.

    A blocking admissibility and a ``supported`` verdict cannot both be true: if
    the program will not accept the claim, this loop has no business having run
    it. And an ``not_supported`` verdict may not rest on admissibility at all -
    that is the modelling error this module exists to prevent.
    """
    state = (verdict or {}).get("state")
    if admissibility.get("state") not in STATES:
        raise ValueError("unknown admissibility state: %r" % (admissibility.get("state"),))
    if is_blocking(admissibility) and state == "supported":
        raise AdmissibilityIsNotVerdict(
            "a claim the program will not accept cannot be supported: %s"
            % explain(admissibility))
    if is_blocking(admissibility) and state == "not_supported":
        raise AdmissibilityIsNotVerdict(
            "admissibility does not contradict a claim; an not_supported verdict needs "
            "a contradiction from a run: %s" % explain(admissibility))
    return {"verdict": verdict, "admissibility": admissibility}


def verify(record: Any) -> list:
    """What is wrong with this record, as a list of sentences."""
    problems = []
    if not isinstance(record, dict):
        return ["an admissibility record is a mapping"]
    if record.get("schema") != SCHEMA:
        problems.append("the schema is %r, not %r" % (record.get("schema"), SCHEMA))
    if record.get("state") not in STATES:
        problems.append("the state %r is not one of %s" % (record.get("state"), ", ".join(STATES)))
    if record.get("state") in BLOCKING and not reasons.known(record.get("reason")):
        problems.append("a blocking state carries a named reason")
    if record.get("state") == ELIGIBLE and record.get("reason"):
        problems.append("an eligible record carries no refusal reason")
    return problems
