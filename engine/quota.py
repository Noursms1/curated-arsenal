# -*- coding: utf-8 -*-
"""What a key has spent today, and how many of its runs are in flight right now.

Two counters, one document each in the state store the access layer already uses.

The daily counter is the quota: one number per account per UTC calendar day. It is
spent when a costly operation starts, and a failure does not give it back, because
the work happened whether or not it produced anything - a scan that fails has still
sent the requests, and a quota that refunds a failure is a quota a failing tool can
spend without limit. A request refused before it started spends nothing: the counter
is written only once the operation is admitted.

The one refund is the case where the premise does not hold: a run the scope guard
refused before it let a single connection out sent nothing, so it did not do the work
the counter measures. Its own log is the evidence, and `refund` is the only way back
in. A run that got even one connection out is charged like any other.

The concurrency guard is in this process, and it holds a lease rather than a flag. A
flag released only by the code returning is a slot that is never released when the
process does not return - a killed function, a crashed worker, a deploy in the middle
of a run - and one leaked slot at a concurrency of one is a key that is dead until
someone restarts the service. Each acquisition carries the moment it was taken and
expires after the longest a run can legitimately take; an acquisition past that is
swept and its slot reused. The lease is not a guess about the run's length: it is
the run's own timeout plus a margin, so a slot is reclaimed only after the work it
belonged to could no longer be running.

Honest boundary: the counter is shared through the store, the guard is per process.
Two instances each allow the ceiling, the same way the per-minute limiter does. The
counters say so in their answer rather than pretending to be fleet-wide.
"""
from __future__ import annotations

import threading
from typing import Any, Dict, Optional, Tuple

from engine import access, limits

DOC_VERSION = 1
MAX_ACCOUNTS = 5000

# The longest a costly run can legitimately take, plus a margin, unless the
# deployment says otherwise. It is the tool timeout this build caps at 300 seconds,
# plus a minute for the process to be gone.
DEFAULT_LEASE_SECONDS = 360


def _ledger_store():
    """The store the quota lives in: the access store, under a key of its own."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(base.url, base.token, "%s:quota" % base.prefix)
    return access.FileStateStore(base.path + ".quota.json")


class QuotaLedger:
    """The daily counter, one entry per account, reset by the UTC date.

    A store that cannot be written does not stop the run: the counter falls back to
    this process's memory and says ``durable: false`` in every answer it gives, so a
    momentary outage does not become an outage of every scan. The fallback is still a
    ceiling, and the flag is how a reader tells the difference.
    """

    def __init__(self, store=None):
        self._store = store
        self._memory: Dict[str, Dict[str, Any]] = {}
        self._lock = threading.Lock()

    @property
    def store(self):
        if self._store is None:
            self._store = _ledger_store()
        return self._store

    def _load(self) -> Tuple[Dict[str, Any], bool]:
        try:
            doc = self.store.load_doc()
        except access.StateUnavailable:
            with self._lock:
                return {"version": DOC_VERSION, "accounts": dict(self._memory)}, False
        if not isinstance(doc, dict):
            return {"version": DOC_VERSION, "accounts": {}}, True
        accounts = doc.get("accounts")
        if not isinstance(accounts, dict):
            accounts = {}
        return {"version": DOC_VERSION, "accounts": accounts}, True

    def _save(self, doc: Dict[str, Any]) -> bool:
        accounts = doc.get("accounts") or {}
        if len(accounts) > MAX_ACCOUNTS:
            # Oldest day first: a record that has not moved since a previous day is
            # the one to drop, because the counter it holds has already reset.
            ordered = sorted(accounts.items(), key=lambda item: str(item[1].get("day") or ""))
            for name, _entry in ordered[: len(accounts) - MAX_ACCOUNTS]:
                accounts.pop(name, None)
        with self._lock:
            self._memory = dict(accounts)
        try:
            self.store.save_doc(doc)
            return True
        except access.StateUnavailable:
            return False

    def _entry(self, accounts: Dict[str, Any], account: str, day: str) -> Dict[str, Any]:
        entry = accounts.get(account)
        if not isinstance(entry, dict) or str(entry.get("day") or "") != day:
            entry = {"day": day, "used": 0}
            accounts[account] = entry
        try:
            entry["used"] = int(entry.get("used") or 0)
        except (TypeError, ValueError):
            entry["used"] = 0
        return entry

    def status(self, account: str, limit: int,
               now: Optional[Any] = None) -> Dict[str, Any]:
        """What is left today, and when the day ends. Never spends anything."""
        moment = now or limits.utcnow()
        day = limits.quota_day(moment)
        reset = limits.quota_reset(moment)
        doc, durable = self._load()
        entry = self._entry(doc["accounts"], account, day)
        used = max(0, int(entry["used"]))
        return {
            "day": day,
            "limit": int(limit),
            "used": used,
            "remaining": max(0, int(limit) - used),
            "resets_at": limits.format_utc(reset),
            "resets_in_seconds": limits.seconds_until(reset, now=moment),
            "durable": durable,
        }

    def statuses(self, wanted: Dict[str, int],
                 now: Optional[Any] = None) -> Dict[str, Dict[str, Any]]:
        """Several accounts' status from one read of the document.

        The admin view lists every caller, and a store round trip per row would turn
        one page load into one request per key. Same numbers as ``status``, read once.
        """
        moment = now or limits.utcnow()
        day = limits.quota_day(moment)
        reset = limits.quota_reset(moment)
        doc, durable = self._load()
        answer: Dict[str, Dict[str, Any]] = {}
        for account, limit in wanted.items():
            entry = self._entry(doc["accounts"], account, day)
            used = max(0, int(entry["used"]))
            answer[account] = {
                "day": day,
                "limit": int(limit),
                "used": used,
                "remaining": max(0, int(limit) - used),
                "resets_at": limits.format_utc(reset),
                "resets_in_seconds": limits.seconds_until(reset, now=moment),
                "durable": durable,
            }
        return answer

    def consume(self, account: str, limit: int,
                now: Optional[Any] = None) -> Tuple[bool, Dict[str, Any]]:
        """Spend one from today's quota. Called when the operation starts.

        Returns ``(spent, status)``. When the quota is already exhausted the counter
        is not written at all: a refused call leaves the document exactly as it was.
        """
        moment = now or limits.utcnow()
        day = limits.quota_day(moment)
        reset = limits.quota_reset(moment)
        doc, durable = self._load()
        entry = self._entry(doc["accounts"], account, day)
        used = max(0, int(entry["used"]))
        if used >= int(limit):
            return False, {
                "day": day,
                "limit": int(limit),
                "used": used,
                "remaining": 0,
                "resets_at": limits.format_utc(reset),
                "resets_in_seconds": limits.seconds_until(reset, now=moment),
                "durable": durable,
            }
        entry["used"] = used + 1
        durable = self._save(doc)
        return True, {
            "day": day,
            "limit": int(limit),
            "used": used + 1,
            "remaining": max(0, int(limit) - used - 1),
            "resets_at": limits.format_utc(reset),
            "resets_in_seconds": limits.seconds_until(reset, now=moment),
            "durable": durable,
        }

    def refund(self, account: str, limit: int,
               now: Optional[Any] = None) -> Optional[Dict[str, Any]]:
        """Give back one scan that was spent but never left the building.

        Called only for a run whose own guard refused every connection it judged,
        so nothing was sent: charging the day for it would spend the allowance on
        work that did not happen, which is the same mistake as charging a request
        that was refused before it started.

        Returns the status after the refund, or None when there was nothing to
        give back - a counter already at zero is not pushed below it, and a caller
        that never spent does not gain a scan. A store that cannot be written
        falls back to this process's memory exactly as `consume` does.
        """
        moment = now or limits.utcnow()
        day = limits.quota_day(moment)
        reset = limits.quota_reset(moment)
        doc, durable = self._load()
        entry = self._entry(doc["accounts"], account, day)
        used = max(0, int(entry["used"]))
        if used <= 0:
            return None
        entry["used"] = used - 1
        durable = self._save(doc)
        return {
            "day": day,
            "limit": int(limit),
            "used": used - 1,
            "remaining": max(0, int(limit) - used + 1),
            "resets_at": limits.format_utc(reset),
            "resets_in_seconds": limits.seconds_until(reset, now=moment),
            "durable": durable,
        }

    def reset(self) -> None:
        """Forget every counter. A test helper; the deployment never calls it."""
        with self._lock:
            self._memory = {}
        try:
            self.store.save_doc({"version": DOC_VERSION, "accounts": {}})
        except access.StateUnavailable:
            pass


class ConcurrencyGuard:
    """Slots per account, held for the length of a run and released by lease.

    ``acquire`` sweeps every acquisition older than the lease before it counts, so a
    slot whose owner never came back is reused instead of blocking the key forever.
    """

    def __init__(self, lease_seconds: int = DEFAULT_LEASE_SECONDS, clock=None):
        self.lease_seconds = int(lease_seconds)
        self._clock = clock or (lambda: limits.utcnow().timestamp())
        self._slots: Dict[str, list] = {}
        self._lock = threading.Lock()

    def _sweep(self, account: str, moment: float) -> int:
        held = [taken for taken in self._slots.get(account, [])
                if moment - taken < self.lease_seconds]
        if held:
            self._slots[account] = held
        else:
            self._slots.pop(account, None)
        return len(held)

    def acquire(self, account: str, ceiling: int,
                now: Optional[float] = None) -> Tuple[bool, Dict[str, Any]]:
        """Take a slot, or say how many are held and when one expires."""
        moment = float(self._clock() if now is None else now)
        with self._lock:
            held = self._sweep(account, moment)
            if held >= int(ceiling):
                oldest = min(self._slots[account])
                expires_in = max(1, int(round(self.lease_seconds - (moment - oldest))))
                return False, {
                    "max_concurrency": int(ceiling),
                    "in_flight": held,
                    "lease_seconds": self.lease_seconds,
                    "slot_frees_in_seconds": expires_in,
                }
            self._slots.setdefault(account, []).append(moment)
            return True, {
                "max_concurrency": int(ceiling),
                "in_flight": held + 1,
                "lease_seconds": self.lease_seconds,
                "slot_frees_in_seconds": self.lease_seconds,
            }

    def release(self, account: str) -> None:
        with self._lock:
            held = self._slots.get(account) or []
            if held:
                held.pop(0)
            if held:
                self._slots[account] = held
            else:
                self._slots.pop(account, None)

    def active(self, account: str) -> int:
        with self._lock:
            return self._sweep(account, float(self._clock()))

    def reset(self) -> None:
        with self._lock:
            self._slots.clear()


QUOTA = QuotaLedger()
CONCURRENCY = ConcurrencyGuard()
