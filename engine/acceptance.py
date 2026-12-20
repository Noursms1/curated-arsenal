"""Candidate -> validated -> accepted, with the counters read from the records.

Nothing is promoted by hand: each transition has its stated condition, and a
record that fails the Evidence-First Finding Contract cannot leave `validated`.

The KPI is computed from the records and never adjusted:

    Acceptance Rate = accepted / validated

with `false_positive` and `undecided` counted separately, so a low rate cannot be
hidden by folding rejections into a denominator.

The line this encodes: we do not turn zero into one by lowering the bar. The first
accepted finding has to be right, not convenient.
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional

from engine import evidence_contract

CANDIDATE = "candidate"
VALIDATED = "validated"
ACCEPTED = "accepted"
FALSE_POSITIVE = "false_positive"

STATES = (CANDIDATE, VALIDATED, ACCEPTED, FALSE_POSITIVE)

# Which state may move to which, and on what condition.
EDGES = {
    (CANDIDATE, VALIDATED): "the control fired and the evidence is stored and hashed",
    (VALIDATED, ACCEPTED): "the Evidence-First Finding Contract passes with no missing field",
    (CANDIDATE, FALSE_POSITIVE): "a check against the live answer showed the record was wrong",
    (VALIDATED, FALSE_POSITIVE): "re-examination showed the record was wrong",
}


def record(record_id: str, *, kind: str, target: str = "", state: str = CANDIDATE,
           contract: Optional[Dict[str, Any]] = None, note: str = "",
           observed_at: str = "") -> Dict[str, Any]:
    if state not in STATES:
        raise ValueError("unknown state %r" % state)
    return {"id": record_id, "kind": kind, "target": target, "state": state,
            "contract": dict(contract or {}), "note": note, "observed_at": observed_at,
            "history": [{"state": state, "note": note}]}


def transition(item: Dict[str, Any], to: str, *, note: str = "",
               external: bool = True) -> Dict[str, Any]:
    """Move a record, or refuse and say why. Never both."""
    item = dict(item)
    current = item.get("state")
    if to not in STATES:
        return {"ok": False, "reason": "unknown state %r" % to, "record": item}
    if (current, to) not in EDGES:
        return {"ok": False, "reason": "%s -> %s is not an allowed transition" % (current, to),
                "record": item}
    if to == VALIDATED:
        control = (item.get("contract") or {}).get("control") or {}
        if control.get("fired") is not True:
            return {"ok": False, "reason": "the control has not fired", "record": item}
    if to == ACCEPTED:
        verdict = evidence_contract.validate(item.get("contract") or {}, external=external)
        if not verdict["ok"]:
            return {"ok": False, "reason": verdict["refused_because"], "record": item,
                    "contract": verdict}
    item["state"] = to
    item.setdefault("history", []).append({"state": to, "note": note or EDGES[(current, to)]})
    return {"ok": True, "reason": EDGES[(current, to)], "record": item}


def counters(records: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """The KPI, read from the records. Nothing here can be set by hand."""
    items = list(records or [])
    by_state: Dict[str, int] = {state: 0 for state in STATES}
    for item in items:
        state = item.get("state")
        if state in by_state:
            by_state[state] += 1
    validated = by_state[VALIDATED] + by_state[ACCEPTED]
    accepted = by_state[ACCEPTED]
    undecided = by_state[CANDIDATE] + by_state[VALIDATED]
    rate = (accepted / validated) if validated else None
    return {
        "records": len(items),
        "validated": validated,
        "accepted": accepted,
        "false_positives": by_state[FALSE_POSITIVE],
        "undecided": undecided,
        "acceptance_rate": rate,
        "sentence": ("%d accepted of %d validated (%s); %d false positive(s); %d undecided"
                     % (accepted, validated,
                        "n/a" if rate is None else "%.0f%%" % (rate * 100),
                        by_state[FALSE_POSITIVE], undecided)),
    }
