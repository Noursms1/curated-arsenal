# -*- coding: utf-8 -*-
"""The plan a caller is on.

A plan is a string from a small fixed set, kept in config/plans.json, so adding
a paid tier is a configuration change and not a migration: add an entry to the
file, deploy, and every caller can be moved onto it from the admin view. What a
tier costs and how it is paid for are not part of this build.

Each plan may set rate_limit_per_minute. Unset (null) means "whatever the
deployment allows" (ARSENAL_RATE_LIMIT_PER_MINUTE), which is why the plans that
ship today change nothing until a tier sets a ceiling of its own. A plan ceiling
never relaxes a program's own limit: that comes from the engagement file or
from HackerOne, and it is applied after this one.

Each plan also says whether it is a subscription. That flag is what
`engine.entitlement` reads to answer whether a capability in the paid layer is
granted, and it is a fact about the plan rather than proof that anyone paid:
this build has no payment processor, so a plan marked as a subscription is a
tier the owner has decided to sell, not a caller who has been charged. It
defaults to false, so a plan added without the flag is not silently sold.

A broken or missing plans file does not lock anyone out. The catalogue falls
back to a single free plan with no ceiling of its own, and admin changes that
name a plan are refused, because the set of valid plans cannot be read.
"""
from __future__ import annotations

import json
import os
import re
import threading
from typing import Any, Dict, List, Optional

PLANS_FILE = os.path.join("config", "plans.json")
PLAN_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

# What the app uses when the file cannot be read: one plan, no ceiling.
FALLBACK_PLAN = {"id": "free", "label": "Free", "rate_limit_per_minute": None,
                 "subscription": False}


class PlanCatalogue:
    """The plans a caller may be on, cached on the file's mtime."""

    def __init__(self, path: Optional[str] = None, base_dir: Optional[str] = None):
        base = os.path.abspath(base_dir or os.getcwd())
        configured = path or PLANS_FILE
        self.path = configured if os.path.isabs(configured) else os.path.join(base, configured)
        self._lock = threading.Lock()
        self._mtime: Optional[float] = None
        self._plans: List[Dict[str, Any]] = []
        self._default: str = FALLBACK_PLAN["id"]
        self._error: Optional[str] = None

    def _load(self) -> None:
        with self._lock:
            try:
                mtime = os.path.getmtime(self.path)
            except OSError:
                self._plans, self._default = [dict(FALLBACK_PLAN)], FALLBACK_PLAN["id"]
                self._mtime, self._error = None, None
                return
            if self._mtime == mtime:
                return
            try:
                with open(self.path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
                plans, default = self._parse(payload)
            except (OSError, ValueError) as exc:
                self._plans, self._default = [dict(FALLBACK_PLAN)], FALLBACK_PLAN["id"]
                self._mtime, self._error = mtime, str(exc)
                return
            self._plans, self._default, self._mtime, self._error = plans, default, mtime, None

    @staticmethod
    def _parse(payload: Any):
        if not isinstance(payload, dict):
            raise ValueError("plans file must be a JSON object")
        raw = payload.get("plans", [])
        if not isinstance(raw, list) or not raw:
            raise ValueError("'plans' must be a non-empty list")
        plans: List[Dict[str, Any]] = []
        seen = set()
        for entry in raw:
            if not isinstance(entry, dict):
                raise ValueError("each plan must be an object")
            plan_id = str(entry.get("id") or "").strip().lower()
            if not PLAN_ID_RE.match(plan_id):
                raise ValueError("invalid plan id: %r" % (entry.get("id"),))
            if plan_id in seen:
                raise ValueError("duplicate plan id: %s" % plan_id)
            seen.add(plan_id)
            ceiling = entry.get("rate_limit_per_minute")
            if ceiling is not None:
                try:
                    ceiling = int(ceiling)
                except (TypeError, ValueError):
                    raise ValueError("plan %s has a non-numeric rate limit" % plan_id)
                if ceiling < 1:
                    raise ValueError("plan %s has a rate limit below 1" % plan_id)
            subscription = entry.get("subscription", False)
            if not isinstance(subscription, bool):
                raise ValueError("plan %s has a non-boolean subscription flag" % plan_id)
            plans.append(
                {
                    "id": plan_id,
                    "label": str(entry.get("label") or plan_id.title()),
                    "rate_limit_per_minute": ceiling,
                    "subscription": subscription,
                    "description": entry.get("description"),
                }
            )
        default = str(payload.get("default") or plans[0]["id"]).strip().lower()
        if default not in seen:
            raise ValueError("default plan %r is not in the plan list" % (default,))
        return plans, default

    def reload(self) -> None:
        self._mtime = None
        self._load()

    @property
    def plans(self) -> List[Dict[str, Any]]:
        self._load()
        return self._plans

    @property
    def default_id(self) -> str:
        self._load()
        return self._default

    @property
    def load_error(self) -> Optional[str]:
        self._load()
        return self._error

    def ids(self) -> List[str]:
        return [plan["id"] for plan in self.plans]

    def is_known(self, plan_id: Any) -> bool:
        return isinstance(plan_id, str) and plan_id.strip().lower() in self.ids()

    def normalise(self, plan_id: Any) -> Optional[str]:
        """The canonical plan id, or None when this build does not know it."""
        if not isinstance(plan_id, str):
            return None
        candidate = plan_id.strip().lower()
        return candidate if candidate in self.ids() else None

    def record_for(self, plan_id: Any) -> Optional[Dict[str, Any]]:
        """The whole plan record, or None when this build does not know the id.

        The record rather than the id is what `engine.entitlement` reads: a plan
        id on its own does not say whether the plan is a subscription, and the
        money model refuses to guess.
        """
        normalised = self.normalise(plan_id)
        for plan in self.plans:
            if plan["id"] == normalised:
                return dict(plan)
        return None

    def is_subscription(self, plan_id: Any) -> bool:
        """Whether this plan is one the paid layer is sold on. Unknown is not one."""
        record = self.record_for(plan_id)
        return bool(record and record.get("subscription"))

    def limit_for(self, plan_id: Any) -> Optional[int]:
        """The per-caller ceiling this plan sets, or None to use the deployment's."""
        normalised = self.normalise(plan_id)
        for plan in self.plans:
            if plan["id"] == normalised:
                return plan["rate_limit_per_minute"]
        return None

    def summary(self) -> Dict[str, Any]:
        return {
            "default": self.default_id,
            "plans": [
                {
                    "id": plan["id"],
                    "label": plan["label"],
                    "rate_limit_per_minute": plan["rate_limit_per_minute"],
                    "subscription": plan["subscription"],
                }
                for plan in self.plans
            ],
            "load_error": self.load_error,
        }
