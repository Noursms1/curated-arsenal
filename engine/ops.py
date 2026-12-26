# -*- coding: utf-8 -*-
"""Which tools a key may run: an explicit set per key, and default deny.

A key used to be able to run every tool the registry holds. That is a large
permission granted by saying nothing: a key issued for one job carried the whole
catalogue, and nobody had ever written down which tools a key was for.

So a key now names a set, a set names its tools one by one, and a key with no set
runs nothing. There is no wildcard: `*` would be the same silence with a word in
it, and the point of the set is that somebody chose each tool on it.

The assignment lives in the deployment's state store, seeded from
`config/op_sets.json` on first read. Seeded rather than read live, because the
admin page edits assignments and a serverless deployment has no repository to
write back to; seeded from a committed file rather than defaulted in code, because
the migration has to be reviewable - the two keys that exist are assigned by name
in that file, and anything the file does not name stops.

Every change to a set or an assignment is logged with who made it and when, in the
same store, for the same reason the other key actions are logged: an operator
changing what a key may do is a fact someone will need to read later.
"""
from __future__ import annotations

import contextvars
import datetime
import json
import os
from typing import Any, Dict, List, Optional, Set

from engine import access

DOC_VERSION = 1
SEED_FILE = os.path.join("config", "op_sets.json")
MAX_LOG = 500


class OpsError(Exception):
    """The set document or the seed file is unusable."""


class OpsDenied(OpsError):
    """This key may not run this tool."""


# The key a request is running under. Set once by the route decorator and read by
# engine code that starts a tool of its own, so a helper deep in a pipeline asks the
# same question the route would. A process with no request (a script, a benchmark)
# has no label and is not subject to a key's set.
_CURRENT_LABEL: contextvars.ContextVar = contextvars.ContextVar("arsenal_key_label",
                                                               default=None)


def set_current_label(label: Optional[str]) -> None:
    _CURRENT_LABEL.set(label)


def current_label() -> Optional[str]:
    return _CURRENT_LABEL.get()


def require(tool_id: Optional[str], book: "Ops" = None) -> None:
    """Refuse this tool for the key this request runs under, or return.

    Called from the places that start a tool outside `app._run_one`: the pipeline and
    the simulator. Those are reached from a route, so the label is set; a script that
    calls them has no label and no key to be refused for.
    """
    label = current_label()
    if label is None:
        return
    denial = (book or Ops()).denial(label, tool_id)
    if denial:
        raise OpsDenied(denial["message"])


def store_from_env():
    """The deployment's store, under an ops key of its own."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(base.url, base.token, "%s:ops" % base.prefix)
    return access.FileStateStore(base.path + ".ops.json")


def seed_path(base_dir: Optional[str] = None) -> str:
    """The committed seed, or the one a test names through the environment."""
    override = os.environ.get("ARSENAL_OPS_FILE")
    if override:
        return override
    root = base_dir or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, SEED_FILE)


def _now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def load_seed(base_dir: Optional[str] = None) -> Dict[str, Any]:
    """The committed sets and assignments, checked rather than trusted."""
    path = seed_path(base_dir)
    try:
        with open(path, encoding="utf-8") as handle:
            payload = json.load(handle)
    except OSError as exc:
        raise OpsError("operation sets are unreadable: %s" % exc)
    except ValueError as exc:
        raise OpsError("operation sets are not JSON: %s" % exc)
    return validate(payload)


def validate(payload: Any) -> Dict[str, Any]:
    """One shape for a set document, whether it came from the seed or the store."""
    if not isinstance(payload, dict):
        raise OpsError("the operation set document must be an object")
    sets = payload.get("sets") or {}
    if not isinstance(sets, dict):
        raise OpsError("'sets' must be an object")
    clean_sets: Dict[str, Dict[str, Any]] = {}
    for name, entry in sets.items():
        name = str(name).strip()
        if not name:
            raise OpsError("a set has no name")
        tools = entry.get("tools") if isinstance(entry, dict) else entry
        if not isinstance(tools, list):
            raise OpsError("set %s must list its tools" % name)
        cleaned: List[str] = []
        for tool in tools:
            tool = str(tool).strip()
            if not tool:
                continue
            if tool == "*":
                # A wildcard is the silence this feature exists to end.
                raise OpsError("set %s lists '*': sets name their tools" % name)
            if tool not in cleaned:
                cleaned.append(tool)
        clean_sets[name] = {
            "tools": cleaned,
            "description": str((entry or {}).get("description") or "") if isinstance(entry, dict) else "",
            "review_by": str((entry or {}).get("review_by") or "") if isinstance(entry, dict) else "",
            "narrowing": str((entry or {}).get("narrowing") or "") if isinstance(entry, dict) else "",
        }
    assignments = payload.get("assignments") or {}
    if not isinstance(assignments, dict):
        raise OpsError("'assignments' must be an object")
    clean_assignments: Dict[str, str] = {}
    for label, name in assignments.items():
        label = str(label).strip()
        name = str(name).strip()
        if not label:
            raise OpsError("an assignment has no key label")
        if name not in clean_sets:
            raise OpsError("key %s is assigned to unknown set %r" % (label, name))
        clean_assignments[label] = name
    return {"version": DOC_VERSION, "sets": clean_sets, "assignments": clean_assignments,
            "log": payload.get("log") if isinstance(payload.get("log"), list) else []}


class Ops:
    """The operation sets and assignments, read and written through a store."""

    def __init__(self, store=None, base_dir: Optional[str] = None):
        self.store = store if store is not None else store_from_env()
        self.base_dir = base_dir

    # ------------------------------------------------------------ reading
    def document(self) -> Dict[str, Any]:
        """The live document, seeded from the committed file when it is empty."""
        try:
            doc = self.store.load_doc()
        except access.StateUnavailable:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("sets"), dict) and doc.get("sets"):
            return validate(doc)
        seeded = load_seed(self.base_dir)
        seeded["seeded_at"] = _now()
        self._save(seeded)
        return seeded

    def _save(self, doc: Dict[str, Any]) -> bool:
        try:
            self.store.save_doc(doc)
            return True
        except Exception:  # noqa: BLE001 - a store that cannot be written is a refused change, not a crash
            return False

    def sets(self) -> Dict[str, Dict[str, Any]]:
        return self.document()["sets"]

    def assignments(self) -> Dict[str, str]:
        return self.document()["assignments"]

    def set_of(self, label: Optional[str]) -> Optional[str]:
        return self.document()["assignments"].get(str(label or ""))

    def tools_for(self, label: Optional[str]) -> Optional[Set[str]]:
        """The tools this key may run, or None when nobody has assigned it one.

        None is not "everything" and not "nothing": it is the state that stops a
        run and says why, which is a different answer from a set that is empty.
        """
        doc = self.document()
        name = doc["assignments"].get(str(label or ""))
        if not name:
            return None
        return set(doc["sets"][name]["tools"])

    def allows(self, label: Optional[str], tool_id: Optional[str]) -> bool:
        allowed = self.tools_for(label)
        return bool(allowed) and str(tool_id or "") in allowed

    def denial(self, label: Optional[str], tool_id: Optional[str]) -> Optional[Dict[str, Any]]:
        """Why this key may not run this tool, or None when it may."""
        doc = self.document()
        name = doc["assignments"].get(str(label or ""))
        if not name:
            return {
                "code": "ops_not_assigned",
                "message": (
                    "This key has no operation set, so it may run no tool. An operation "
                    "set names the tools a key is for; until one is assigned, the key is "
                    "refused rather than given the catalogue."),
                "detail": {"key_label": label, "tool_id": tool_id},
            }
        if str(tool_id or "") in set(doc["sets"][name]["tools"]):
            return None
        return {
            "code": "ops_not_allowed",
            "message": (
                "This key's operation set (%s) does not include %s. A set names its tools "
                "one by one; ask for the tool to be added rather than for the set to be "
                "widened." % (name, tool_id)),
            "detail": {"key_label": label, "tool_id": tool_id, "set": name},
        }

    # ------------------------------------------------------------ writing
    def assign(self, label: str, set_name: str, *, actor: str,
               note: Optional[str] = None) -> Dict[str, Any]:
        """Give a key a set, and record who did it."""
        doc = self.document()
        if set_name not in doc["sets"]:
            raise OpsError("no set named %r" % set_name)
        previous = doc["assignments"].get(label)
        doc["assignments"][label] = set_name
        self._log(doc, actor, "assign", label, {"from": previous, "to": set_name, "note": note})
        if not self._save(doc):
            raise OpsError("the assignment could not be stored")
        return doc["assignments"]

    def unassign(self, label: str, *, actor: str, note: Optional[str] = None) -> Dict[str, Any]:
        doc = self.document()
        previous = doc["assignments"].pop(label, None)
        self._log(doc, actor, "unassign", label, {"from": previous, "note": note})
        if not self._save(doc):
            raise OpsError("the change could not be stored")
        return doc["assignments"]

    def edit_set(self, name: str, tools: List[str], *, actor: str,
                 note: Optional[str] = None) -> Dict[str, Any]:
        """Replace a set's tool list. A set is a list of tools, never a pattern."""
        doc = self.document()
        if name not in doc["sets"]:
            raise OpsError("no set named %r" % name)
        before = list(doc["sets"][name]["tools"])
        doc["sets"][name] = dict(doc["sets"][name], tools=list(tools))
        doc = validate(doc)
        added = sorted(set(tools) - set(before))
        removed = sorted(set(before) - set(tools))
        self._log(doc, actor, "edit_set", name, {"added": added, "removed": removed, "note": note})
        if not self._save(doc):
            raise OpsError("the set could not be stored")
        return doc["sets"][name]

    def _log(self, doc: Dict[str, Any], actor: str, action: str, subject: str,
             detail: Dict[str, Any]) -> None:
        entries = doc.get("log") if isinstance(doc.get("log"), list) else []
        entries.append({"at": _now(), "actor": str(actor or "unknown"), "action": action,
                        "subject": subject, "detail": detail})
        doc["log"] = entries[-MAX_LOG:]

    def log(self, limit: int = 50) -> List[Dict[str, Any]]:
        entries = self.document().get("log") or []
        return entries[-limit:]

    # ------------------------------------------------------------ the inventory
    def inventory(self, labels: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        """Every key, the set it is on, and how many tools that set names.

        This is the migration's own record: a key appears here with the set it was
        assigned by name, and a key with no set appears with `None` rather than
        being left out - an inventory that silently omits the unassigned keys is
        how a default deny turns into an unexplained refusal at three in the morning.
        """
        doc = self.document()
        wanted = list(labels) if labels is not None else sorted(doc["assignments"])
        rows: List[Dict[str, Any]] = []
        for label in wanted:
            name = doc["assignments"].get(label)
            rows.append({
                "key_label": label,
                "set": name,
                "tools": len(doc["sets"][name]["tools"]) if name else 0,
                "review_by": (doc["sets"][name].get("review_by") if name else "") or None,
                "assigned": bool(name),
            })
        return rows
