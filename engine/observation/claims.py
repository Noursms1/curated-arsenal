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
    not_supported       a run contradicted the claim. This is the only route to
                      not_supported, and it requires the contradiction itself:
                      the observation, the run, and the evidence set.

Two rules ride with the states, because both were wrong in the model this
replaces:

* Admissibility is not a verdict. A target out of scope, or a class the policy
  excludes, cannot make a claim not_supported - that is a separate record beside
  the verdict (engine.observation.admissibility).
* A verdict pins the evidence set it judged. Revision 2 that says "not_supported"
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
NOT_SUPPORTED = "not_supported"

# The token this model used before the rename, kept only so a record that carries it is
# refused by name instead of being read as the new one. Nothing writes it.
LEGACY_UNSUPPORTED = "unsupported"
STATES = (CANNOT_DETERMINE, SUPPORTED, NOT_SUPPORTED)

# The block a migration writes onto a record it rewrote (engine.observation.migrate). It
# names the token the record was written with, so a migrated record still says that it
# predates the rename rather than reading as one written under the new name. The record's
# own hash covers this block like every other field, so it cannot be added to or edited
# without the hash noticing.
MIGRATED = "migrated"

OBSERVED = "observed"
CONTRADICTED = "contradicted"
ABSENT = "absent"
OUTCOMES = (OBSERVED, CONTRADICTED, ABSENT)

# Where the failure sits, beside the state. The state says whether the evidence supports
# the claim; this says where the chain broke, because "cannot_determine" alone cannot tell
# evidence that never arrived from evidence that arrived and was read wrongly, and a claim
# that could not be checked is not a claim that was checked and found false.
#
# The words are the claim's own axis, and they are not the vulnerability's vocabulary:
# this record never carries `confirmed`, `not_confirmed` or a `verdict` key.
PLACE_EVENT = "event"
PLACE_ARRIVAL = "arrival"
PLACE_UNDERSTANDING = "understanding"
PLACE_NONE = "none"
PLACES = (PLACE_EVENT, PLACE_ARRIVAL, PLACE_UNDERSTANDING, PLACE_NONE)

# What a record written before this field existed reads as. Not `none`: a record that never
# said where it failed did not say nothing failed, and an unknown is not a clean result.
PLACE_UNKNOWN = "unknown"

# The sentence `verify()` reports for a record that carries no place at all. `incomplete()`
# hands the same string back, so a caller can tell an absence from a defect without reading
# the words: the absence is the record's, the defect is not.
PLACE_ABSENT = ("the place is unknown: this record was written before the field existed, "
                "and it does not say where it failed")

# The kind of record, on the record. The state words are the claim's, and the record says
# which object it is so a reader never has to infer it from the word inside.
RECORD_CLAIM = "claim"

PLACE_WORDS = {
    PLACE_EVENT: "the event itself was not established",
    PLACE_ARRIVAL: "the evidence did not arrive, arrived late, or has a gap in time",
    PLACE_UNDERSTANDING: ("the evidence arrived and was read wrongly, as to its scope or "
                          "its impact"),
    PLACE_NONE: "no failure: the evidence arrived, was understood, and settled it",
}

# Every named reason maps to the place it puts the failure. The table is closed in the same
# way `reasons.REASONS` is: `tests/test_observation_claims_place.py` asserts this covers
# every reason, so a new reason cannot arrive without a place.
PLACE_FOR_REASON = {
    # nothing reached the target: the evidence never arrived
    "out_of_scope": PLACE_ARRIVAL,
    "scope_unverified": PLACE_ARRIVAL,
    "scope_unknown": PLACE_ARRIVAL,
    "class_ineligible": PLACE_ARRIVAL,
    "class_unknown": PLACE_ARRIVAL,
    "automation_not_stated": PLACE_ARRIVAL,
    "automation_forbidden": PLACE_ARRIVAL,
    "automation_needs_validation": PLACE_ARRIVAL,
    "effect_not_read_only": PLACE_ARRIVAL,
    "request_not_single": PLACE_ARRIVAL,
    "identification_unmet": PLACE_ARRIVAL,
    "rate_ceiling_unknown": PLACE_ARRIVAL,
    "target_not_declared": PLACE_ARRIVAL,
    "request_failed": PLACE_ARRIVAL,
    "no_run": PLACE_ARRIVAL,
    "run_refused": PLACE_ARRIVAL,
    "run_failed": PLACE_ARRIVAL,
    "control_refused": PLACE_ARRIVAL,
    "policy_changed": PLACE_ARRIVAL,
    "evidence_missing": PLACE_ARRIVAL,
    # the run happened and the thing is not there
    "observation_absent": PLACE_EVENT,
    "control_absent": PLACE_EVENT,
    # the evidence arrived and does not decide the claim
    "control_matched": PLACE_UNDERSTANDING,
    "observation_not_of_this_class": PLACE_UNDERSTANDING,
}

# The place each state carries when it is not a named-reason refusal.
PLACE_FOR_STATE = {
    SUPPORTED: PLACE_NONE,
    NOT_SUPPORTED: PLACE_EVENT,
}


def place_for(state: str, reason: Optional[str] = None) -> str:
    """Where the failure sits for this state, and for this reason when it has one.

    `cannot_determine` is the only state that needs the reason to place it: the other two
    are decided by what the evidence did. A reason this table does not carry is refused
    rather than defaulted, because a default would put every unknown refusal in one place
    and lose the distinction this field exists for.
    """
    if state in PLACE_FOR_STATE:
        return PLACE_FOR_STATE[state]
    if state != CANNOT_DETERMINE:
        raise VerdictError("the state %r has no place of failure" % (state,))
    place = PLACE_FOR_REASON.get(reason)
    if place is None:
        raise VerdictError("the reason %r has no place of failure recorded" % (reason,))
    return place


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


def seal(record: Dict[str, Any]) -> Dict[str, Any]:
    """The record with the hash that covers it.

    Public so a migration can re-seal a record it rewrote without reaching for a private
    name: two ways of sealing would be two hashes for one record.
    """
    return _seal(record)


def digest_of(record: Dict[str, Any]) -> str:
    """The digest this record's contents have, without the stored hash."""
    return _hash(record)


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
        "record_type": RECORD_CLAIM,
        "submission_id": submission_id,
        "revision": 1,
        "state": CANNOT_DETERMINE,
        "reason": "no_run",
        # Nothing has run, so the failure is at arrival: the evidence never arrived.
        "place": place_for(CANNOT_DETERMINE, "no_run"),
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
                "not_supported needs the contradiction itself, not the word for it")
        state = NOT_SUPPORTED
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
        "record_type": RECORD_CLAIM,
        "submission_id": previous.get("submission_id"),
        "revision": int(previous.get("revision") or 0) + 1,
        "state": state,
        "reason": reason,
        # Beside the state: where the chain broke. A supported claim has no failure; a
        # contradicted one failed at the event; a cannot_determine takes the place its
        # named reason puts it in.
        "place": place_for(state, reason),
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


def place_of(record: Dict[str, Any]) -> str:
    """Where this record failed, or `unknown` when it never said.

    Old records - written before the field existed - read as `unknown`. They are not
    `none`: a record that never said where it failed did not say nothing failed.
    """
    stored = str((record or {}).get("place") or "").strip().lower()
    return stored if stored else PLACE_UNKNOWN


def incomplete(record: Any) -> List[Dict[str, str]]:
    """The fields this record does not carry, each with the reason it does not.

    A record written before a field existed never said what that field records. The absence
    is reported, never filled: a state implies a place under this model, and deriving the
    place from it would put an observation on the record that the record never made. The
    reason comes from the record's own migration block when it has one, and `problem` is the
    exact sentence `verify()` reports, so incompleteness is distinguishable from a defect by
    asking rather than by reading the words.
    """
    out: List[Dict[str, str]] = []
    if not isinstance(record, dict):
        return out
    block = record.get(MIGRATED)
    reasons = block.get("absent") if isinstance(block, dict) else None
    if not str(record.get("place") or "").strip():
        reason = ""
        if isinstance(reasons, dict):
            reason = str(reasons.get("place") or "").strip()
        out.append({
            "field": "place",
            "reason": reason or "the record was written before the place field existed",
            "problem": PLACE_ABSENT,
        })
    return out


def quote(record: Dict[str, Any]) -> str:
    """The verdict in one line, with the reason it rests on and where it failed."""
    state = record.get("state")
    if state == CANNOT_DETERMINE:
        return "cannot_determine (%s, place %s): %s" % (
            record.get("reason"), place_of(record),
            reasons.sentence(record.get("reason")))
    if state == SUPPORTED:
        link = record.get("link") or {}
        return "supported by run %s, evidence set %s (no failure)" % (
            link.get("run_id"), canonical.short(link.get("evidence_set_hash")))
    if state == NOT_SUPPORTED:
        link = record.get("link") or {}
        return "not_supported: contradicted by run %s, evidence set %s (the event is not there)" % (
            link.get("run_id"), canonical.short(link.get("evidence_set_hash")))
    return "not a verdict"


def verify(record: Any) -> List[str]:
    problems: List[str] = []
    if not isinstance(record, dict):
        return ["a verdict is a mapping"]
    if record.get("schema") != SCHEMA:
        problems.append("the schema is %r, not %r" % (record.get("schema"), SCHEMA))
    record_type = str(record.get("record_type") or "").strip().lower()
    if not record_type:
        problems.append("the record does not say what kind of record it is")
    elif record_type != RECORD_CLAIM:
        problems.append("the record says it is a %r record; this is the claim record"
                        % (record_type,))
    state = record.get("state")
    if state == LEGACY_UNSUPPORTED:
        # A decision, not a side effect of a rename: the old token is refused rather than
        # read as the new one. A record that says `unsupported` was written under a
        # vocabulary this model no longer has, and silently re-reading it as
        # `not_supported` would hide that the record predates the rename. New writes carry
        # the canonical token; an old one is refused by name, with the token to use.
        problems.append(
            "the state %r is the old name: this model stores %r, and a record carrying the "
            "old token is refused rather than read as the new one"
            % (state, NOT_SUPPORTED))
    elif state not in STATES:
        problems.append("the state %r is not one of %s" % (state, ", ".join(STATES)))
    if state == CANNOT_DETERMINE and not reasons.known(record.get("reason")):
        problems.append("cannot_determine carries a named reason")
    place = record.get("place")
    if not str(place or "").strip():
        problems.extend(item["problem"] for item in incomplete(record)
                        if item["field"] == "place")
    elif place not in PLACES:
        problems.append("the record says where it failed, one of %s" % ", ".join(PLACES))
    elif state in STATES:
        try:
            expected = place_for(state, record.get("reason"))
        except VerdictError as exc:
            problems.append(str(exc))
        else:
            if place != expected:
                problems.append(
                    "the place %r does not fit %s (%s): the reason puts it at %r"
                    % (place, state, record.get("reason"), expected))
    if state == NOT_SUPPORTED:
        contradiction = record.get("contradiction")
        if not isinstance(contradiction, dict) or not contradiction.get("detail"):
            problems.append("not_supported carries the contradiction it rests on")
    if state in (SUPPORTED, NOT_SUPPORTED):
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
    problems.extend(_migration_problems(record))
    if record.get("hash") != _hash(record):
        problems.append("the record's hash does not cover its contents")
    return problems


def _migration_problems(record: Dict[str, Any]) -> List[str]:
    """What a record's `migrated` block has to say, when it has one.

    The block is the record's own account of where it came from, and it is checked like any
    other claim on the record: the origin is the old token by name, the record now reads as
    that token's new name, the pre-migration hash is kept, and the fields the migration says
    it supplied are on the record while the fields it says it left absent are not.

    What this check cannot do, stated here so no reader takes it for more: it establishes
    that the migration's account of itself is well formed and consistent with the record it
    sits on. It does not establish that the record it describes ever existed. `original_hash`
    is a fingerprint the migration asserts; it becomes evidence only when someone compares it
    against a copy of the old record or an external reference, and that comparison is not
    this function's.
    """
    block = record.get(MIGRATED)
    if block is None:
        return []
    if not isinstance(block, dict):
        return ["the migration block names the token the record was written with"]
    problems: List[str] = []
    if block.get("from_state") != LEGACY_UNSUPPORTED:
        problems.append(
            "a migration records the token the record was written with (%r); this one says %r"
            % (LEGACY_UNSUPPORTED, block.get("from_state")))
    if record.get("state") != NOT_SUPPORTED:
        problems.append(
            "a migrated record reads as %r, the new name of the old token, not %r"
            % (NOT_SUPPORTED, record.get("state")))
    if not canonical.is_digest(block.get("original_hash")):
        problems.append("the migration keeps the hash the record had before it was rewritten")
    filled = block.get("filled")
    if not isinstance(filled, list) or not all(isinstance(name, str) for name in filled):
        problems.append("the migration names the fields it supplied, as a list")
        filled = []
    for name in filled:
        if not str(record.get(name) or "").strip():
            problems.append(
                "the migration says it supplied %r, and the record does not carry it"
                % (name,))
    absent = block.get("absent")
    if absent is not None and not isinstance(absent, dict):
        problems.append("the migration names the fields it left absent, with the reason")
    elif isinstance(absent, dict):
        for name, reason in absent.items():
            if not isinstance(name, str) or not str(reason or "").strip():
                problems.append("the migration names the fields it left absent, with the "
                                "reason")
            elif name in filled:
                problems.append("the field %r is both supplied and left absent by the "
                                "migration" % (name,))
            elif str(record.get(name) or "").strip():
                problems.append("the migration says it left %r absent, and the record "
                                "carries it" % (name,))
    if not str(block.get("by") or "").strip():
        problems.append("the migration says what ran it")
    if not str(block.get("at") or "").strip():
        problems.append("the migration says when it ran")
    return problems


def tally(records: Any) -> Dict[str, Any]:
    """How many claim records sit in each place, with the unknowns beside them.

    `unknown` is the absence of an answer - a record written before the field existed -
    and it is never counted as `none`. `counted` is the four places and `total` is every
    record handed in.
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
    out["record_type"] = RECORD_CLAIM
    return out
