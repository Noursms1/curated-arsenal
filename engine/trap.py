# -*- coding: utf-8 -*-
"""The trap register: what was planted, where, and whether it is still armed.

A trap is a stage in a hunt, not a catalogue tool. It is built for one hypothesis,
in one environment, and it stops existing when the hypothesis is answered or the
date passes. This module is the book and the life cycle. It is not the trap: the
host that answers a canary or holds a decoy runs outside Arsenal, in the analysis
companion or an execution environment, and Arsenal neither hosts a lure nor holds
the key a canary value is derived from.

Four rules the life cycle holds:

- **a trap is armed only through the gate.** `trap_policy.check` runs on every
  record, a refused record is returned with its codes and is not stored, and a
  record that passes is stored armed.
- **a single-use canary is burned by its first touch.** A second touch is refused
  as a touch on a trap that is no longer armed, which is a different answer from
  "nothing happened".
- **the event cap is enforced here, the rate is not.** The record has to declare
  both; the cap is a count this module keeps, and the rate is enforced where the
  trap runs, because that is where the traffic is.
- **disarming is a person's act.** An agent, an automated run or the system cannot
  disarm a trap, re-arm one or delete its record, and the record says who did.
- **halting is not.** A halt stops planting and stops accepting touches, at once and
  with nothing able to go around it, and it is the one thing the system must be able
  to do on its own. A halt changes no trap's state and no event: the register is the
  record of what happened, so stopping it stops what comes next and leaves what is
  there exactly as it is. It is recorded with the actor that pulled it, which for a
  halt is `system` as often as a person.

The store is the deployment's existing state store under its own key, the same as
run history and the OAST registration, so nothing here needs a writable
filesystem.
"""
from __future__ import annotations

import datetime
import secrets
from typing import Any, Dict, List, Optional

from engine import access
from engine import trap_policy

DOC_VERSION = 1
STATE_SUFFIX = ".traps.json"

STATES = ("armed", "fired", "expired", "disarmed")

# A register that grows without a limit is a register nobody reads. Events are
# dropped oldest-first; the traps themselves are not, because a trap is a decision
# that was made and its row is the record of it.
MAX_EVENTS = 5000

# The words an agent, a scheduled run and the platform write where a person's name
# belongs. None of them may disarm a trap.
NOT_A_PERSON = trap_policy.AGENT_APPROVERS


class TrapError(RuntimeError):
    """The register could not be read or written."""


def store_from_env():
    """The deployment's store, under a trap key of its own."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(base.url, base.token, "%s:traps" % base.prefix)
    return access.FileStateStore(base.path + STATE_SUFFIX)


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")


def new_trap_id() -> str:
    """An identifier that carries nothing about the target, the program or the user."""
    return "trap-" + secrets.token_hex(8)


def _load(store) -> Dict[str, Any]:
    doc = store.load_doc()
    if not doc:
        return {"version": DOC_VERSION, "traps": [], "events": []}
    if not isinstance(doc, dict) or not isinstance(doc.get("traps"), list):
        raise TrapError("the trap register is not a register")
    doc.setdefault("events", [])
    doc.setdefault("version", DOC_VERSION)
    return doc


def _save(store, doc: Dict[str, Any]) -> None:
    events = doc.get("events") or []
    if len(events) > MAX_EVENTS:
        doc["events"] = events[-MAX_EVENTS:]
    store.save_doc(doc)


def _record(doc: Dict[str, Any], trap_id: str) -> Optional[Dict[str, Any]]:
    for row in doc["traps"]:
        if row.get("trap_id") == trap_id:
            return row
    return None


def _log(doc: Dict[str, Any], trap_id: str, kind: str, **extra: Any) -> None:
    row = {"trap_id": trap_id, "kind": kind, "at": _now()}
    row.update(extra)
    doc.setdefault("events", []).append(row)


def halted(store=None) -> Optional[Dict[str, Any]]:
    """The halt in force, or None. Reading it changes nothing."""
    halt = _load(store or store_from_env()).get("halt") or {}
    return halt if halt.get("at") else None


def halt(*, reason: Any, by: Any = "system", store=None) -> Dict[str, Any]:
    """Stop planting and stop accepting touches, now, without touching the record.

    This is the switch that has to work when nobody is at a keyboard, so the system
    may pull it. It is deliberately not the same act as disarming: a disarm ends one
    trap and is a person's decision, and a halt ends nothing. It stops what would
    come next and leaves every trap, every state and every recorded event exactly
    where they are, because a halt that edited the record would be a halt that could
    hide the thing it was pulled for.
    """
    if not str(reason or "").strip():
        return {"ok": False, "reason": "no_reason",
                "detail": "a halt is recorded with a reason, or it is not a halt"}
    store = store or store_from_env()
    doc = _load(store)
    actor = str(by or "system").strip() or "system"
    moment = _now()
    doc["halt"] = {"at": moment, "reason": str(reason).strip(), "by": actor}
    _log(doc, "", "halt", by=actor, reason=str(reason).strip(), at=moment)
    _save(store, doc)
    return {"ok": True, "reason": "halted", "halt": doc["halt"]}


def resume(*, by: Any, reason: Any, store=None) -> Dict[str, Any]:
    """Lift a halt. Planting again is a person's act, the same as planting at all."""
    if not _person(by):
        return {"ok": False, "reason": "not_a_person",
                "detail": "a halt is lifted by a person, not by an agent or a run"}
    if not str(reason or "").strip():
        return {"ok": False, "reason": "no_reason"}
    store = store or store_from_env()
    doc = _load(store)
    if not (doc.get("halt") or {}).get("at"):
        return {"ok": False, "reason": "not_halted"}
    doc["halt"] = {}
    _log(doc, "", "resume", by=str(by).strip(), reason=str(reason).strip())
    _save(store, doc)
    return {"ok": True, "reason": "resumed"}


def register(record: Dict[str, Any], *, store=None, now: Optional[str] = None) -> Dict[str, Any]:
    """Gate a record and store it armed, or return the codes that stop it."""
    store = store or store_from_env()
    in_force = halted(store=store)
    if in_force:
        return {"ok": False, "refusals": ["halted"],
                "reason": "the register is halted: %s" % in_force.get("reason"),
                "trap": None}
    candidate = dict(record or {})
    candidate.setdefault("trap_id", new_trap_id())
    candidate.setdefault("planted_at", now or _now())

    decision = trap_policy.check(candidate, now=now)
    if not decision["allowed"]:
        return {"ok": False, "refusals": list(decision["refusals"]),
                "reason": decision["reason"], "trap": None}

    doc = _load(store)
    if _record(doc, candidate["trap_id"]) is not None:
        return {"ok": False, "refusals": ["duplicate_trap_id"],
                "reason": "a trap with this identifier is already registered", "trap": None}

    trap = {
        "trap_id": candidate["trap_id"],
        "hypothesis_id": str(candidate.get("hypothesis_id") or
                             (candidate.get("hypothesis") or {}).get("id") or "").strip(),
        "kind": candidate["kind"],
        "environment": candidate["environment"],
        "scope_ref": str(candidate.get("scope_ref") or "").strip(),
        "planted_at": candidate["planted_at"],
        "expires_at": candidate["expires_at"],
        "state": "armed",
        "armed_at": now or _now(),
        "single_use": bool(candidate.get("single_use")),
        "canary_fingerprint": str(candidate.get("canary_fingerprint") or ""),
        "allowed_interactions": list(candidate.get("allowed_interactions") or []),
        "control_ref": str(candidate.get("control_ref") or ""),
        "kill_switch": str(candidate.get("kill_switch") or ""),
        "rate_cap": dict(candidate.get("rate_cap") or {}),
        "template_id": str(candidate.get("template_id") or ""),
        "template_version": str(candidate.get("template_version") or ""),
        "approved_by": str(candidate.get("approved_by") or ""),
        "touches": 0,
    }
    doc["traps"].append(trap)
    _log(doc, trap["trap_id"], "arm", by=trap["approved_by"],
         environment=trap["environment"])
    _save(store, doc)
    return {"ok": True, "refusals": [], "reason": "registered and armed", "trap": trap}


def load(trap_id: str, store=None) -> Optional[Dict[str, Any]]:
    """One trap's row, or None. Reading does not change the state."""
    return _record(_load(store or store_from_env()), trap_id)


def traps(store=None) -> List[Dict[str, Any]]:
    return list(_load(store or store_from_env())["traps"])


def events(trap_id: Optional[str] = None, store=None) -> List[Dict[str, Any]]:
    rows = _load(store or store_from_env()).get("events") or []
    if trap_id is None:
        return list(rows)
    return [row for row in rows if row.get("trap_id") == trap_id]


def _person(by: Any) -> bool:
    name = str(by or "").strip()
    return bool(name) and name.lower() not in NOT_A_PERSON


def disarm(trap_id: str, *, by: Any, reason: Any, store=None) -> Dict[str, Any]:
    """Take one trap out of service. A person does this, and the record says who."""
    if not _person(by):
        return {"ok": False, "reason": "not_a_person",
                "detail": "a trap is disarmed by a person, not by an agent or a run"}
    if not str(reason or "").strip():
        return {"ok": False, "reason": "no_reason",
                "detail": "a trap is disarmed with a reason, or it is not disarmed"}
    store = store or store_from_env()
    doc = _load(store)
    trap = _record(doc, trap_id)
    if trap is None:
        return {"ok": False, "reason": "unknown_trap"}
    if trap["state"] != "armed":
        return {"ok": False, "reason": "trap_%s" % trap["state"]}
    trap["state"] = "disarmed"
    trap["disarmed_by"] = str(by).strip()
    trap["disarmed_reason"] = str(reason).strip()
    _log(doc, trap_id, "disarm", by=str(by).strip(), reason=str(reason).strip())
    _save(store, doc)
    return {"ok": True, "reason": "disarmed", "trap": trap}


def kill_all(*, by: Any, reason: Any, store=None) -> Dict[str, Any]:
    """Take every armed trap out of service at once.

    This is the switch a person pulls when something is wrong and there is no time
    to read the register first, so it does not ask which traps: it disarms all of
    them and returns their identifiers.
    """
    if not _person(by):
        return {"ok": False, "reason": "not_a_person", "disarmed": []}
    if not str(reason or "").strip():
        return {"ok": False, "reason": "no_reason", "disarmed": []}
    store = store or store_from_env()
    doc = _load(store)
    disarmed: List[str] = []
    for trap in doc["traps"]:
        if trap["state"] == "armed":
            trap["state"] = "disarmed"
            trap["disarmed_by"] = str(by).strip()
            trap["disarmed_reason"] = str(reason).strip()
            _log(doc, trap["trap_id"], "disarm", by=str(by).strip(),
                 reason=str(reason).strip())
            disarmed.append(trap["trap_id"])
    _save(store, doc)
    return {"ok": True, "reason": "disarmed %d trap(s)" % len(disarmed),
            "disarmed": disarmed}


def expire_due(*, store=None, now: Optional[str] = None) -> Dict[str, Any]:
    """Close the traps whose date has passed. A trap that outlives its date is a bug."""
    store = store or store_from_env()
    doc = _load(store)
    moment = now or _now()
    expired: List[str] = []
    for trap in doc["traps"]:
        if trap["state"] != "armed":
            continue
        if str(trap.get("expires_at") or "") <= moment:
            trap["state"] = "expired"
            _log(doc, trap["trap_id"], "expire", at=moment)
            expired.append(trap["trap_id"])
    if expired:
        _save(store, doc)
    return {"expired": expired}


def note_touch(trap_id: str, *, actor: str, effect: str = "", store=None,
               now: Optional[str] = None) -> Dict[str, Any]:
    """Record a touch, and answer with the state the trap is in afterwards.

    A touch on a trap that is not armed is refused rather than counted: "the canary
    was already burned" and "the canary answered again" are different facts, and
    one of them is the interesting one.
    """
    if actor not in ("driver", "target", "unknown"):
        return {"ok": False, "reason": "unknown_actor", "state": None, "touches": 0}
    store = store or store_from_env()
    doc = _load(store)
    in_force = halted(store=store)
    if in_force:
        return {"ok": False, "reason": "halted", "state": None,
                "touches": 0, "detail": "the register is halted: %s" % in_force.get("reason")}
    trap = _record(doc, trap_id)
    if trap is None:
        return {"ok": False, "reason": "unknown_trap", "state": None, "touches": 0}
    if trap["state"] != "armed":
        return {"ok": False, "reason": "trap_%s" % trap["state"],
                "state": trap["state"], "touches": trap.get("touches", 0)}

    trap["touches"] = int(trap.get("touches") or 0) + 1
    _log(doc, trap_id, "touch", actor=actor, effect=effect or "", at=now or _now())

    cap = int((trap.get("rate_cap") or {}).get("max_events") or 0)
    if trap.get("single_use"):
        trap["state"] = "fired"
    elif cap and trap["touches"] >= cap:
        trap["state"] = "expired"
        _log(doc, trap_id, "expire", reason="event_cap_reached")
    _save(store, doc)
    return {"ok": True, "reason": "touch recorded", "state": trap["state"],
            "touches": trap["touches"]}


def status(store=None) -> Dict[str, Any]:
    """The register as counts, each computed from the rows it describes."""
    doc = _load(store or store_from_env())
    by_state = {name: 0 for name in STATES}
    touches = 0
    for trap in doc["traps"]:
        state = trap.get("state")
        if state in by_state:
            by_state[state] += 1
        touches += int(trap.get("touches") or 0)
    halt = doc.get("halt") or {}
    return {"traps": len(doc["traps"]), "by_state": by_state,
            "touches": touches, "events": len(doc.get("events") or []),
            "halted": bool(halt.get("at")), "halt_reason": halt.get("reason", "")}
