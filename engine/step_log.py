# -*- coding: utf-8 -*-
"""The step ledger: every step of a hunt, with the policy reading it carried.

The run history keeps runs; this keeps steps. A run record answers "what did this run
find". A step record answers "what did I do, on which program, under which sentence of
its policy, and did the policy allow it" - for every action taken, including the ones
that ran nothing: a manual step, a request by hand, a phase that stopped at its gate.

What is kept is the compact entry `engine.step_policy.ledger_entry` builds: the step,
its verdict, the quoted sentence, the section it came from, who decided a step the
policy did not settle, and the policy version. The policy text itself is not kept here:
it may change, and a copy of it in a ledger would be a second source of truth for what a
program allows.

Storage is the deployment's existing state store, under a key of its own, so this adds
no new dependency. Entries are capped oldest-first, because a ledger nobody can load is
not a record.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from . import access, history

DOC_VERSION = 1
MAX_ENTRIES = 400
MAX_BYTES = 256 * 1024
KEY_SUFFIX = ":steps"


class StepLogError(RuntimeError):
    """The ledger could not be read or written."""


def store_from_env():
    """The deployment's store, under a ledger key of its own."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(base.url, base.token, "%s%s" % (base.prefix, KEY_SUFFIX))
    return access.FileStateStore(base.path + ".steps.json")


def _load(store: Any) -> Dict[str, Any]:
    try:
        doc = store.load_doc()
    except Exception as exc:  # noqa: BLE001 - an unreadable ledger is not a crash
        raise StepLogError("the step ledger could not be read: %s" % exc)
    if not isinstance(doc, dict):
        return {"version": DOC_VERSION, "entries": []}
    doc.setdefault("version", DOC_VERSION)
    doc.setdefault("entries", [])
    if not isinstance(doc["entries"], list):
        doc["entries"] = []
    return doc


def _trim(doc: Dict[str, Any]) -> Dict[str, Any]:
    entries = doc.get("entries") or []
    if len(entries) > MAX_ENTRIES:
        entries = entries[-MAX_ENTRIES:]
    while entries and len(json.dumps(entries)) > MAX_BYTES:
        entries = entries[1:]
    doc["entries"] = entries
    return doc


def append(entry: Dict[str, Any], store: Any = None,
           owner: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Keep one step, and say so when the store would not take it.

    The owner is written onto the row: a step names a program, a target and a time,
    and a list of them is one caller's work, not the deployment's.
    """
    if not isinstance(entry, dict) or not entry.get("verdict"):
        raise StepLogError("a ledger entry needs a verdict")
    cleaned = history.owner_of({"owner": owner}) if owner else None
    if cleaned:
        entry = dict(entry, owner=cleaned)
    store = store if store is not None else store_from_env()
    try:
        doc = _load(store)
        doc["entries"].append(entry)
        store.save_doc(_trim(doc))
    except StepLogError:
        raise
    except Exception as exc:  # noqa: BLE001 - the deployment store may be read-only
        raise StepLogError("the step ledger could not be written: %s" % exc)
    return entry


def record_approval(decision: Dict[str, Any], store: Any = None) -> Dict[str, Any]:
    """Keep a human approval, so a step can find it and no body field can forge it.

    The approval is stored rather than trusted from the request that runs the step:
    a `proceed` typed into a payload is a claim, and a stored approval with the
    person's key label on it, the program, the step and the policy version, is a
    record. One approval is one step at one policy version - nothing here grants
    anything wider.
    """
    if not isinstance(decision, dict) or decision.get("approval") != "human":
        raise StepLogError("an approval has to be the person's, and say so")
    store = store if store is not None else store_from_env()
    try:
        doc = _load(store)
        doc.setdefault("approvals", [])
        doc["approvals"].append(decision)
        if len(doc["approvals"]) > MAX_ENTRIES:
            doc["approvals"] = doc["approvals"][-MAX_ENTRIES:]
        store.save_doc(doc)
    except StepLogError:
        raise
    except Exception as exc:  # noqa: BLE001 - the store may be read-only
        raise StepLogError("the approval could not be written: %s" % exc)
    return decision


def find_approval(program: Optional[str], step: Dict[str, Any],
                  policy_version: Optional[Dict[str, Any]],
                  store: Any = None, *, approver: Optional[str] = None,
                  ) -> Optional[Dict[str, Any]]:
    """The newest approval this caller gave for exactly this step and policy version.

    An approval is a consent from a specific principal to a specific act, not an
    answer to a policy question that anyone may reuse. So the caller that gave it is
    part of what makes it an approval: one caller's decision never answers another
    caller's step.

    A record with no approver on it is history, not consent. Rows written before the
    approver was kept stay in the ledger and are readable as the record of what
    happened, and they approve nothing for anybody - including for the person who
    most likely gave them.
    """
    store = store if store is not None else store_from_env()
    wanted = str(approver or "").strip()
    if not wanted:
        return None
    doc = _load(store)
    mine = (policy_version or {})
    for decision in reversed(doc.get("approvals") or []):
        if not isinstance(decision, dict) or decision.get("approval") != "human":
            continue
        if str(decision.get("approver_key") or "").strip() != wanted:
            continue
        if str(decision.get("program") or "") != str(program or ""):
            continue
        approved = decision.get("step") or {}
        if str(approved.get("kind") or "") != str(step.get("kind") or ""):
            continue
        if str(approved.get("id") or "") != str(step.get("id") or ""):
            continue
        if str(approved.get("target") or "") != str(step.get("target") or ""):
            continue
        # The question the person answered is part of the act. It is compared here, on
        # the field, and not through the claim hash: a step whose policy is silent about
        # several things gives every one of those questions the same claim, so a hash
        # comparison would pass the case this exists to catch. A row written before the
        # question was kept records none, and none matches no question.
        if str(approved.get("question") or "") != str(step.get("question") or ""):
            continue
        theirs = decision.get("policy_version") or {}
        if str(theirs.get("kind") or "") != str(mine.get("kind") or ""):
            continue
        if mine.get("kind") == "hackerone_policy_version":
            if str(theirs.get("id") or "") != str(mine.get("id") or ""):
                continue
        elif (theirs.get("sha256") or "") != (mine.get("sha256") or ""):
            continue
        return decision
    return None


def entries(store: Any = None, *, program: Optional[str] = None,
            limit: int = 200,
            owner: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    """The steps this caller may read, newest last, optionally for one program.

    The program filter is not a permission: a program is public, so filtering by it
    listed every caller's steps, with their targets and approval times. The owner is
    the permission, the same rule runs use: a caller reads its own, and no owner on
    the caller means the admin view, which reads every one. A step recorded before
    rows carried an owner belongs to no caller, so a caller does not read it.
    """
    store = store if store is not None else store_from_env()
    doc = _load(store)
    rows = [row for row in doc.get("entries") or [] if isinstance(row, dict)]
    rows = [row for row in rows if history.belongs_to(row, owner)]
    if program:
        rows = [row for row in rows if str(row.get("program") or "") == str(program)]
    if limit and limit > 0:
        rows = rows[-limit:]
    return rows
