"""The rules that stop a count of matches from being reported as a finding.

Every function here exists because of a case that got it wrong first. The cases
are in `docs/ANTI-PATTERNS.md`; this module is the part a run cannot argue with.

The one line they come from: a configuration is not a vulnerability, and a count
of matches is not a count of anything.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional

# A signal source can produce a lead. It can never produce a finding.
KINDS = ("finding", "informational", "signal")

# Where a target came from decides whether it can enter a queue at all.
SCOPE_PROVENANCE = "structured_scope"
EXTERNAL_PROVENANCE = ("infostealer", "paste_dump", "leak_list", "breach_corpus",
                       "third_party_dataset")

DEFAULT_MAX_EVIDENCE_AGE = timedelta(hours=72)


def classify(*, impact: str, control: str, proven: bool) -> Dict[str, Any]:
    """What this record is, decided by what proves it rather than by how it reads.

    A record with no impact is `informational` however loud its evidence is; a
    record with an impact but no control is `signal` - a lead, not a finding.
    """
    impact_text = (impact or "").strip()
    control_text = (control or "").strip()
    if not impact_text or impact_text.lower() in ("none", "nothing", "n/a", "no impact"):
        return {"kind": "informational",
                "reason": "no impact to state, so there is nothing a program could act on"}
    if not control_text:
        return {"kind": "signal",
                "reason": "an impact is claimed but no control proves it fired"}
    if not proven:
        return {"kind": "signal",
                "reason": "the control exists but has not fired"}
    return {"kind": "finding", "reason": "impact stated and a control proved it fired"}


def admit_target(target: str, *, provenance: str,
                 in_scope: bool, automation_permitted: bool) -> Dict[str, Any]:
    """Whether a target may enter a queue, and why not when it may not.

    `provenance` is where the target came from. Anything other than the program's
    own structured scope is refused here regardless of scope: a host that appears
    in an infostealer log is not made in-scope by the coincidence, and this gate
    does not care whether it would answer.
    """
    if provenance in EXTERNAL_PROVENANCE or provenance != SCOPE_PROVENANCE:
        return {"admitted": False, "state": "lead_only",
                "reason": "provenance is %s; an external dataset can only produce a lead a "
                          "human approves, never a queued target" % (provenance or "unknown")}
    if not in_scope:
        return {"admitted": False, "state": "out_of_scope",
                "reason": "the program's structured scope does not contain this target"}
    if not automation_permitted:
        return {"admitted": False, "state": "blocked_by_policy",
                "reason": "the program's policy does not permit automated testing"}
    return {"admitted": True, "state": "queued", "reason": "in scope, automation permitted"}


def count_proven(items: Iterable[Dict[str, Any]]) -> int:
    """Count what was proven, never what matched.

    An item counts only when it says so itself: `proven is True`, or a verdict of
    `finding`. A match, a hit, an observation or an unproven control adds nothing.
    """
    total = 0
    for item in items or []:
        if not isinstance(item, dict):
            continue
        if item.get("proven") is True or item.get("verdict") == "finding":
            total += 1
    return total


def summarise(items: Iterable[Dict[str, Any]]) -> Dict[str, Any]:
    """A report-ready count that cannot be inflated by matches."""
    items = list(items or [])
    proven = count_proven(items)
    by_kind: Dict[str, int] = {}
    for item in items:
        if isinstance(item, dict):
            kind = item.get("kind") or item.get("verdict") or "unknown"
            by_kind[str(kind)] = by_kind.get(str(kind), 0) + 1
    return {
        "matched": len(items),
        "proven": proven,
        "sentence": ("%d proven item(s); %d record(s) matched in total, and the matched "
                     "count is not a finding count" % (proven, len(items))),
        "by_kind": by_kind,
    }


def parse_time(value: Any) -> Optional[datetime]:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    if not value:
        return None
    text = str(value).strip().replace("Z", "+00:00")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


def evidence_age(observed_at: Any, now: Optional[datetime] = None) -> Dict[str, Any]:
    """How old an observation is. Evidence without a time is not evidence."""
    now = now or datetime.now(timezone.utc)
    parsed = parse_time(observed_at)
    if parsed is None:
        return {"observed_at": None, "age_seconds": None, "age": "unknown", "known": False}
    seconds = int((now - parsed).total_seconds())
    return {"observed_at": parsed.isoformat(), "age_seconds": seconds,
            "age": _humanise(seconds), "known": True}


def _humanise(seconds: int) -> str:
    if seconds < 90:
        return "%ds ago" % max(seconds, 0)
    if seconds < 5400:
        return "%dm ago" % (seconds // 60)
    if seconds < 172800:
        return "%dh ago" % (seconds // 3600)
    return "%dd ago" % (seconds // 86400)


def can_hold_open(record: Dict[str, Any], *, now: Optional[datetime] = None,
                  max_age: timedelta = DEFAULT_MAX_EVIDENCE_AGE) -> Dict[str, Any]:
    """Stale evidence cannot hold a finding open. It becomes a lead again."""
    now = now or datetime.now(timezone.utc)
    age = evidence_age((record or {}).get("observed_at") or (record or {}).get("last_seen"), now=now)
    if not age["known"]:
        return {"holds": False, "state": "unproven",
                "reason": "no observation time, so nothing can be held open on it", "age": age}
    if age["age_seconds"] > max_age.total_seconds():
        return {"holds": False, "state": "stale",
                "reason": "evidence is %s old, past the %s limit" % (age["age"], max_age),
                "age": age}
    return {"holds": True, "state": "fresh", "reason": "evidence is %s old" % age["age"], "age": age}


def validate_finding(finding: Dict[str, Any], *, now: Optional[datetime] = None,
                     max_age: timedelta = DEFAULT_MAX_EVIDENCE_AGE) -> Dict[str, Any]:
    """The gate a record must pass before it is reported as a finding."""
    finding = dict(finding or {})
    decision = classify(impact=finding.get("impact") or finding.get("why_it_matters") or "",
                        control=finding.get("control") or finding.get("control_ref") or "",
                        proven=bool(finding.get("proven") or finding.get("evidence")))
    hold = can_hold_open(finding, now=now, max_age=max_age)
    ok = decision["kind"] == "finding" and hold["holds"]
    return {
        "reported_as": "finding" if ok else ("informational" if decision["kind"] == "informational" else "lead"),
        "kind": decision["kind"],
        "classification": decision["reason"],
        "evidence": hold,
        "ok": ok,
    }
