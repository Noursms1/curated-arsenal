# -*- coding: utf-8 -*-
"""What a run is worth as evidence, in three states, with every revision pinned.

The three states answer one question, and only one: does the evidence in hand
support the claim that the effect is real?

    cannot_determine  the evidence does not decide it. Not a failure, not a
                      finding, and not a clean result: a recorded state with a
                      named reason. Most honest answers are this one.
    supported         a run observed the effect, and the verdict names that run
                      and the evidence set hash it judged, so a later revision
                      can say exactly what changed.
    unsupported       a run contradicted the claim. This is the only route to
                      unsupported, and it requires the contradiction itself:
                      the observation, the run, and the evidence set.

Two rules ride with the states, because both were wrong in the model this
replaces:

* Admissibility is not a verdict. A target out of scope, or a class the policy
  excludes, cannot make a claim unsupported - that is a separate record beside
  the verdict (engine.observation.admissibility).
* A verdict pins the evidence set it judged. Revision 2 that says "unsupported"
  where revision 1 said "cannot_determine" is readable only if both name the
  evidence they rested on.

Revisions are append-only: each one links the hash of the one before it, so a
history cannot be rewritten in place.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from engine.observation import canonical, reasons

SCHEMA = "arsenal-verdict/1"

CANNOT_DETERMINE = "cannot_determine"
SUPPORTED = "supported"
UNSUPPORTED = "unsupported"
STATES = (CANNOT_DETERMINE, SUPPORTED, UNSUPPORTED)

OBSERVED = "observed"
CONTRADICTED = "contradicted"
ABSENT = "absent"
OUTCOMES = (OBSERVED, CONTRADICTED, ABSENT)


class VerdictError(ValueError):
    """A verdict that would claim more than its evidence carries."""


class UnprovenContradiction(VerdictError):
    """Unsupported was asked for without a contradiction behind it."""


class NotTheLatest(VerdictError):
    """A revision was built on a verdict that is not the newest one."""


class EvidenceMismatch(VerdictError):
    """The verdict pins an evidence set other than the one it was given."""


def _hash(record: Dict[str, Any]) -> str:
    body = {key: value for key, value in record.items() if key != "hash"}
    return canonical.digest(body)


def _seal(record: Dict[str, Any]) -> Dict[str, Any]:
    record["hash"] = _hash(record)
    return record


def _link(run: Optional[Dict[str, Any]], evidence_set: str) -> Dict[str, Any]:
    return {
        "run_id": (run or {}).get("run_id"),
        "evidence_set_hash": evidence_set,
    }


def first(submission_id: str, *, pins: Dict[str, Any], at: str,
          engine_version: str,
          admissibility: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Revision 1: nothing has been observed yet, and the reason says so."""
    record = {
        "schema": SCHEMA,
        "submission_id": submission_id,
        "revision": 1,
        "state": CANNOT_DETERMINE,
        "reason": "no_run",
        "sentence": reasons.sentence("no_run"),
        "link": None,
        "contradiction": None,
        "admissibility": admissibility,
        "pins": dict(pins),
        "engine_version": engine_version,
        "decided_at": at,
        "previous": None,
    }
    return _seal(record)


def revise(previous: Dict[str, Any], *, observation: Dict[str, Any],
           run: Dict[str, Any], pins: Dict[str, Any], at: str,
           engine_version: str,
           admissibility: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The next revision, decided by one observation of one run.

    ``observation`` is what the run showed: an outcome, the claim it was read
    against, and - for a contradiction - the exchange that contradicts it. The
    verdict never reads a payload for a reason the observation did not name.
    """
    if not isinstance(previous, dict) or previous.get("state") not in STATES:
        raise NotTheLatest("the previous verdict is not a verdict record")
    problems = verify(previous)
    if problems:
        raise NotTheLatest("the previous verdict does not verify: %s" % "; ".join(problems))

    outcome = (observation or {}).get("outcome")
    if outcome not in OUTCOMES:
        raise VerdictError("an observation outcome is one of %s" % ", ".join(OUTCOMES))

    status = (run or {}).get("status")
    evidence = pins.get("evidence_set")
    if not canonical.is_digest(evidence):
        raise EvidenceMismatch("a verdict pins its evidence set by hash")

    blocking = (admissibility or {}).get("state") in ("ineligible", "refused")

    if blocking and outcome == OBSERVED:
        raise VerdictError(
            "a claim the program will not accept cannot be supported by this loop")

    if status in ("refused", "failed"):
        state = CANNOT_DETERMINE
        reason = "run_refused" if status == "refused" else "run_failed"
        link = None
        contradiction = None
    elif outcome == CONTRADICTED:
        contradiction = (observation or {}).get("contradiction")
        if not isinstance(contradiction, dict) or not contradiction.get("detail"):
            raise UnprovenContradiction(
                "unsupported needs the contradiction itself, not the word for it")
        state = UNSUPPORTED
        reason = None
        link = _link(run, evidence)
    elif outcome == OBSERVED:
        if status != "completed" or not (run or {}).get("response"):
            raise VerdictError("supported needs a completed run that captured a response")
        state = SUPPORTED
        reason = None
        link = _link(run, evidence)
        contradiction = None
    else:
        state = CANNOT_DETERMINE
        named = (observation or {}).get("reason")
        reason = named if reasons.known(named) else "observation_absent"
        link = _link(run, evidence)
        contradiction = None

    record = {
        "schema": SCHEMA,
        "submission_id": previous.get("submission_id"),
        "revision": int(previous.get("revision") or 0) + 1,
        "state": state,
        "reason": reason,
        "sentence": reasons.sentence(reason) if reason else None,
        "claim": (observation or {}).get("claim"),
        "detail": (observation or {}).get("detail"),
        "link": link,
        "contradiction": contradiction,
        "admissibility": admissibility,
        "pins": dict(pins),
        "engine_version": engine_version,
        "decided_at": at,
        "previous": {"revision": previous.get("revision"),
                     "hash": previous.get("hash")},
    }
    return _seal(record)


def is_failure(record: Dict[str, Any]) -> bool:
    """cannot_determine is not a failure. Nothing in this model is."""
    return False


def quote(record: Dict[str, Any]) -> str:
    """The verdict in one line, with the reason it rests on."""
    state = record.get("state")
    if state == CANNOT_DETERMINE:
        return "cannot_determine (%s): %s" % (record.get("reason"),
                                              reasons.sentence(record.get("reason")))
    if state == SUPPORTED:
        link = record.get("link") or {}
        return "supported by run %s, evidence set %s" % (
            link.get("run_id"), canonical.short(link.get("evidence_set_hash")))
    if state == UNSUPPORTED:
        link = record.get("link") or {}
        return "unsupported: contradicted by run %s, evidence set %s" % (
            link.get("run_id"), canonical.short(link.get("evidence_set_hash")))
    return "not a verdict"


def verify(record: Any) -> List[str]:
    problems: List[str] = []
    if not isinstance(record, dict):
        return ["a verdict is a mapping"]
    if record.get("schema") != SCHEMA:
        problems.append("the schema is %r, not %r" % (record.get("schema"), SCHEMA))
    state = record.get("state")
    if state not in STATES:
        problems.append("the state %r is not one of %s" % (state, ", ".join(STATES)))
    if state == CANNOT_DETERMINE and not reasons.known(record.get("reason")):
        problems.append("cannot_determine carries a named reason")
    if state == UNSUPPORTED:
        contradiction = record.get("contradiction")
        if not isinstance(contradiction, dict) or not contradiction.get("detail"):
            problems.append("unsupported carries the contradiction it rests on")
    if state in (SUPPORTED, UNSUPPORTED):
        link = record.get("link") or {}
        if not link.get("run_id"):
            problems.append("%s names the run that decided it" % state)
        if not canonical.is_digest(link.get("evidence_set_hash")):
            problems.append("%s pins the evidence set it judged" % state)
    if not isinstance(record.get("pins"), dict) or not canonical.is_digest(
            (record.get("pins") or {}).get("evidence_set")):
        problems.append("every verdict pins an evidence set")
    if record.get("revision") and record["revision"] > 1:
        previous = record.get("previous") or {}
        if previous.get("revision") != record["revision"] - 1 or not canonical.is_digest(
                previous.get("hash")):
            problems.append("a later revision links the one before it")
    if record.get("hash") != _hash(record):
        problems.append("the record's hash does not cover its contents")
    return problems
