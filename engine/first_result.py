# -*- coding: utf-8 -*-
"""The first verified result a caller had, kept as a fact about that caller.

The state this module exists to hold did not exist: "this caller has had a
verified result" was not written down anywhere, so nothing could be enforced on
it, and a rule that says "payment becomes mandatory after the first successful
hunt" had nothing to read. A successful hunt is not a request, not a run and not
a report. It is a result that was verified:

    found           a finding carrying what produced it, or
    no_finding_in_checked_scope
                    a run that counted what it examined, found nothing, and
                    recorded the surface, class of check and time it ran.

A not-checked run never counts, however many of them a caller makes, because the
point of the state is that it cannot be reached by running tools and getting
nothing back.

Only the first is kept. The record is a threshold, not a tally: the day a caller
crossed it and which run took them across. That is deliberately smaller than a
history, because this is the one fact a paywall would be built on and a fact that
changes with every run is not a threshold.
"""
from __future__ import annotations

from typing import Any, Dict, Optional

from engine import access
from engine import verdict as verdict_model


class FirstResultError(ValueError):
    """A first result this build cannot record, with the reason it names."""


class NotAVerifiedResult(FirstResultError):
    """Something that is not a verified result tried to become the threshold."""


def store_from_env():
    """The deployment's store, under a key of its own."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(
            base.url, base.token, "%s:first-result" % base.prefix
        )
    return access.FileStateStore(base.path + ".first-result.json")


class FirstResult:
    """Who has had a verified result, and when they first did."""

    def __init__(self, store=None):
        self.store = store if store is not None else store_from_env()

    def _load(self) -> Dict[str, Any]:
        try:
            doc = self.store.load_doc()
        except access.StateUnavailable as exc:
            raise FirstResultError("the first-result record could not be read: %s" % exc)
        if not isinstance(doc, dict):
            return {"version": 1, "first": {}}
        first = doc.get("first")
        doc["first"] = first if isinstance(first, dict) else {}
        doc["version"] = 1
        return doc

    def _save(self, doc: Dict[str, Any]) -> None:
        try:
            self.store.save_doc(doc)
        except access.StateUnavailable as exc:
            raise FirstResultError("the first-result record could not be written: %s" % exc)

    def record(self, *, caller_id: str, label: str, run_id: Optional[str],
               verdict: Any, at: str) -> Dict[str, Any]:
        """Keep this caller's first verified result, if they have not had one.

        A verdict that is not a verified result is refused by name rather than
        stored as a threshold nobody crossed. A caller who already has one keeps
        the first: this is the day the rule started applying to them, not the last
        time they did good work.
        """
        word = verdict_model.require(verdict)
        if word not in verdict_model.BILLABLE:
            raise NotAVerifiedResult(
                "refused: %s is not a verified result, so it cannot be a caller's first"
                % word)
        clean = str(label or "").strip()
        if not clean:
            raise FirstResultError("a first result needs the caller's label")
        doc = self._load()
        existing = doc["first"].get(clean)
        if isinstance(existing, dict):
            return existing
        entry = {
            "label": clean,
            "caller_id": str(caller_id or ""),
            "run_id": run_id,
            "verdict": word,
            "at": at,
        }
        doc["first"][clean] = entry
        self._save(doc)
        return entry

    def for_label(self, label: str) -> Optional[Dict[str, Any]]:
        entry = self._load()["first"].get(str(label or "").strip())
        return entry if isinstance(entry, dict) else None

    def has_verified(self, label: str) -> bool:
        return self.for_label(label) is not None

    def summary(self) -> Dict[str, Any]:
        doc = self._load()
        first = doc["first"]
        return {
            "callers_with_a_verified_result": len(first),
            "first": sorted(first.values(), key=lambda row: str(row.get("at") or "")),
        }
