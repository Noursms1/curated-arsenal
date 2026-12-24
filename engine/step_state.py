# -*- coding: utf-8 -*-
"""The six inputs a step stands on, each with its value, its source and its state.

A step's verdict is only as good as the inputs behind it, and a number is not allowed
to be wider than its evidence. So every input is reported as one of four states:

* `live` - the value was established for this step, in this request.
* `cached` - the value comes from an earlier read, and the time of that read travels
  with it. A cached value is never shown as live.
* `unknown` - the value was not established, and the reason is on it. Unknown never
  becomes zero, never becomes a default, and never becomes a blank that reads as fine.
* `not_applicable` - this step does not read this input at all, and it says so rather
  than showing a placeholder.

The set is closed: policy, scope, identification, limits, class, automation. A panel
that grows past these six is a dashboard, and a dashboard is read the way a dashboard
is read - glanced at, not trusted per value.

This module holds no state and reads nothing. The door that starts the step gathers
what it already established and hands it here, so the panel cannot invent a value the
door never read.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

READER = "step_state/1"

LIVE = "live"
CACHED = "cached"
UNKNOWN = "unknown"
NOT_APPLICABLE = "not_applicable"

STATES = (LIVE, CACHED, UNKNOWN, NOT_APPLICABLE)

INPUTS = ("policy", "scope", "identification", "limits", "class", "automation")

LABELS = {
    "policy": "Program policy",
    "scope": "Scope",
    "identification": "Identification",
    "limits": "Limits",
    "class": "Class",
    "automation": "Automation",
}


def entry(
    value: Any = None,
    *,
    source: Optional[str] = None,
    state: str = LIVE,
    at: Optional[str] = None,
    reason: Optional[str] = None,
    note: Optional[str] = None,
) -> Dict[str, Any]:
    """One input, with the three things it must always carry: value, source, state."""
    if state not in STATES:
        raise ValueError("unknown input state %r: one of %s" % (state, ", ".join(STATES)))
    if state == UNKNOWN and not reason:
        raise ValueError("an unknown value has to say why it is unknown")
    if state == NOT_APPLICABLE and not reason:
        raise ValueError("an input that does not apply has to say so")
    if state == CACHED and not at:
        raise ValueError("a cached value has to carry the time of the read it came from")
    return {
        "value": value,
        "source": source,
        "state": state,
        "at": at,
        "reason": reason,
        "note": note,
    }


def live(value: Any, source: Optional[str] = None, *, at: Optional[str] = None,
         note: Optional[str] = None) -> Dict[str, Any]:
    return entry(value, source=source, state=LIVE, at=at, note=note)


def cached(value: Any, source: Optional[str], at: str,
           note: Optional[str] = None) -> Dict[str, Any]:
    return entry(value, source=source, state=CACHED, at=at, note=note)


def unknown(reason: str, source: Optional[str] = None) -> Dict[str, Any]:
    return entry(None, source=source, state=UNKNOWN, reason=reason)


def not_applicable(reason: str) -> Dict[str, Any]:
    return entry(None, state=NOT_APPLICABLE, reason=reason)


def panel(**inputs: Dict[str, Any]) -> Dict[str, Any]:
    """The six inputs for one step. An input nobody gathered says it does not apply."""
    gathered: Dict[str, Dict[str, Any]] = {}
    for name in INPUTS:
        got = inputs.get(name)
        gathered[name] = got if isinstance(got, dict) else not_applicable(
            "this step does not read %s" % LABELS[name].lower())
    unestablished = [name for name in INPUTS if gathered[name].get("state") == UNKNOWN]
    return {
        "inputs": gathered,
        "unestablished": unestablished,
        "reader": READER,
    }


def note(report: Dict[str, Any]) -> Optional[str]:
    """One line saying which inputs the step could not establish, in their own words."""
    if not isinstance(report, dict):
        return None
    unestablished = list(report.get("unestablished") or [])
    if not unestablished:
        return None
    inputs = report.get("inputs") or {}
    parts = []
    for name in unestablished:
        got = inputs.get(name) or {}
        parts.append("%s: %s" % (LABELS.get(name, name), got.get("reason") or "unknown"))
    return "This step could not establish " + "; ".join(parts) + "."
