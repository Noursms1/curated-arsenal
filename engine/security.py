# -*- coding: utf-8 -*-
"""Access control for every route that can start a tool.

Three gates, in order, and all of them fail closed:

  1. A per-caller key in the X-Arsenal-Key header (or a Bearer token),
     checked against the hashes committed in config/api_keys.json
     (engine.keys). An unknown or revoked key is refused, and a key file with
     no active key answers 503 and runs nothing, so a misconfigured deploy is
     closed rather than open.

  2. A per-key and per-caller sliding-window rate limit. Both buckets are
     counted at the same ceiling, so a second key under one caller cannot
     raise it; and once a program resolves, a per-program limit applies too,
     because programs differ in how much automated traffic they allow.

  2b. On a costly route - one that runs a tool or a scan - a daily quota and a
     concurrency slot (engine.quota), separate from cheap checks like a
     sign-in or a settings read. An invocation spends the quota when it starts,
     not when it succeeds, and a request refused before it starts spends
     nothing. Over the ceiling the next invocation is refused, never queued.

  3. Scope: the caller names a program and the target must match an entry
     stored for that program (engine.engagements). Routes call
     ApiCall.authorize(program, target) before any tool starts.

A refusal that names a time names the latest moment the caller may come back:
the rate window opening, the quota resetting, or whichever is later. Both are
computed from one reading of the clock, so the promise a refusal makes and the
time it names cannot disagree.

Denials never echo the secret and never list stored scope entries.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import os
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import wraps
from typing import Any, Callable, Deque, Dict, Optional, Set, Tuple

from flask import g, jsonify, request

from . import asset_ledger, contract, limits, quota
from .access import AccessControl, AccessError
from .engagements import EngagementStore
from .keys import KeyStore
from .scope import Authorization, ScopeDenied, ScopeError
from engine.refusal import APP_GUARD, PARTY_REQUIRED_CODES, PROGRAM_SCOPE

API_KEY_HEADER = "X-Arsenal-Key"
ADMIN_HEADER = "X-Arsenal-Admin"

# The identity an admin action is recorded under. It comes from the one credential
# the admin surface accepts, never from a request body: a caller that could name
# itself in the body could write any actor it liked into the audit log.
ADMIN_ACTOR = "admin"
ADMIN_SECRET_ENV = "ARSENAL_ADMIN_SECRET"
MIN_ADMIN_SECRET_LENGTH = 32
ADMIN_LIMIT_PER_MINUTE = 10
# The page asks for four things every time it loads and one more for every decision it
# carries, so a single ceiling of ten a minute refused the owner the moment he acted on a
# row. A request that carries the secret gets a ceiling sized for the page; a request that
# does not gets the tight one above, which is where guessing is stopped.
ADMIN_REQUESTS_PER_MINUTE = 120
FORM_LIMIT_PER_WINDOW = 5
FORM_WINDOW_SECONDS = 600
GLOBAL_LIMIT_ENV = "ARSENAL_RATE_LIMIT_PER_MINUTE"
DEFAULT_GLOBAL_LIMIT = 12
WINDOW_SECONDS = 60

# What a deployment without a readable plan still enforces on a costly route. The
# free numbers, because a fallback that enforced nothing would be the null ceiling
# this build removed.
COSTLY_QUOTA_ENV = "ARSENAL_COSTLY_QUOTA_PER_DAY"
COSTLY_CONCURRENCY_ENV = "ARSENAL_COSTLY_CONCURRENCY"
LEASE_ENV = "ARSENAL_COSTLY_LEASE_SECONDS"


class ApiDenied(Exception):
    """A request that must not proceed. Carries the response to send."""

    def __init__(
        self,
        code: str,
        message: str,
        http_status: int,
        detail: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
        party: Optional[str] = None,
    ):
        from engine.refusal import PARTY_LABELS, require_party

        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status
        self.detail = detail or {}
        self.headers = headers or {}
        # A denial whose code names a party's decision cannot be built without
        # one. A malformed request has no party and passes None.
        self.party = require_party(code, party)
        self.party_label = PARTY_LABELS[self.party] if self.party else None


def _hash_caller(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


# The headers a platform sets for the request it received. Both are read for
# the value a proxy appended (the last one), never the value a caller chose (the
# first), because a caller can send any list it likes. X-Forwarded-For comes
# first because it is the header a deployment's own proxy maintains, and the
# platform this app is deployed on replaces it at the edge, so what arrives is
# the platform's value and not the caller's. X-Vercel-Forwarded-For is read when
# nothing sets X-Forwarded-For, because Vercel records the address it saw under
# that name too.
ADDRESS_HEADERS = ("X-Forwarded-For", "X-Vercel-Forwarded-For")


def client_ip() -> str:
    """Best-effort caller address. Only used to bucket unauthenticated routes.

    A caller that sends its own header list must not choose the bucket it lands
    in, so the last value is used: that is the one the nearest proxy appended,
    and a list the caller wrote cannot reach it. Without a proxy the header is
    absent and the socket address is used instead.
    """
    for name in ADDRESS_HEADERS:
        value = request.headers.get(name, "")
        if not value:
            continue
        candidate = value.split(",")[-1].strip()[:64]
        if candidate:
            return candidate
    return (request.remote_addr or "unknown")[:64]


def global_limit() -> int:
    raw = os.environ.get(GLOBAL_LIMIT_ENV, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_GLOBAL_LIMIT
    return value if value >= 1 else DEFAULT_GLOBAL_LIMIT


def _monotonic() -> float:
    """The one clock the limiter reads, so a test can move it."""
    return time.monotonic()


def costly_quota() -> int:
    return _env_positive_int(COSTLY_QUOTA_ENV, limits.FALLBACK_NUMBERS["daily_quota"])


def costly_concurrency() -> int:
    return _env_positive_int(COSTLY_CONCURRENCY_ENV,
                             limits.FALLBACK_NUMBERS["max_concurrency"])


def lease_seconds() -> int:
    return _env_positive_int(LEASE_ENV, quota.DEFAULT_LEASE_SECONDS)


def _env_positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return default
    return value if value >= 1 else default


class RateLimiter:
    """Sliding-window counter, in memory, per process.

    Serverless instances do not share this state, so the limit is a guard
    rail rather than a hard quota across the fleet. It stops one caller from
    hammering one instance, which is what an open scanning service needs
    first.
    """

    def __init__(self, window_seconds: int = WINDOW_SECONDS, max_buckets: int = 20000):
        self.window_seconds = window_seconds
        self.max_buckets = max_buckets
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()

    def hit(self, bucket: str, limit: int, now: Optional[float] = None) -> Tuple[bool, int, int]:
        """Record one hit. Returns (allowed, remaining, retry_after_seconds)."""
        moment = time.monotonic() if now is None else now
        cutoff = moment - self.window_seconds
        with self._lock:
            if len(self._hits) > self.max_buckets:
                self._prune(cutoff)
            hits = self._hits.setdefault(bucket, deque())
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= limit:
                # Rounded up: a caller who waits exactly as long as the refusal said
                # and is refused again has been given a false promise.
                remaining = self.window_seconds - (moment - hits[0])
                retry_after = max(1, int(remaining) + (1 if remaining > int(remaining) else 0))
                return False, 0, retry_after
            hits.append(moment)
            return True, max(0, limit - len(hits)), 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()

    def _prune(self, cutoff: float) -> None:
        stale = [key for key, hits in self._hits.items() if not hits or hits[-1] <= cutoff]
        for key in stale:
            self._hits.pop(key, None)


LIMITER = RateLimiter()
# The request form is public and writes a record, so it gets a second, slower
# window than the per-minute one every open route shares.
FORM_LIMITER = RateLimiter(window_seconds=FORM_WINDOW_SECONDS)


def admin_secret() -> Optional[str]:
    """The admin secret this deployment was given, or None when it has none.

    A short value is treated as unset: a guessable admin secret would be worse
    than a disabled admin view, because it issues keys.
    """
    raw = os.environ.get(ADMIN_SECRET_ENV, "").strip()
    if len(raw) < MIN_ADMIN_SECRET_LENGTH:
        return None
    return raw


def admin_configured() -> bool:
    return admin_secret() is not None


@dataclass
class ApiCall:
    """Per-request state shared by the route body."""

    scan_id: str
    started_at: datetime
    caller_id: str
    authenticated: bool
    engagements: Optional[EngagementStore] = None
    key_label: Optional[str] = None
    authorization: Optional[Authorization] = None
    tool_id: Optional[str] = None
    tool_version: Optional[str] = None
    fields: Dict[str, Any] = field(default_factory=dict)
    authorized_programs: Set[str] = field(default_factory=set)
    account_id: str = ""
    numbers: Optional[Dict[str, Any]] = None
    slot_held: bool = False
    quota_status: Optional[Dict[str, Any]] = None
    # Set by a route at the moment it starts a tool. A costly request is admitted
    # and spends the day's quota before the route body runs, so a refusal that
    # comes from a gate in front of the run has spent a scan for nothing. The flag
    # is what tells the two apart: no tool started, the charge goes back.
    run_started: bool = False
    # The ledger store this call has resolved, kept so one request does not
    # resolve it once per target it authorises.
    _ledger_store: Optional[Any] = None

    def _record_asset(self, program: str, target: str, verdict: str,
                      sentence: Optional[str] = None,
                      reason: Optional[str] = None) -> None:
        """The ledger row for a scope decision, written before the step it allows.

        A route authorises a target and then starts a tool; the row is written
        here, between the two, so the record of the verdict exists before the
        step the verdict permits.

        A refusal whose row cannot be written leaves the refusal standing: the
        caller is being told what the scope said, and the record of it is not the
        answer, so `fields['asset_ledger']` carries the failure and the refusal
        goes out. An allow is different. The row is the evidence that this target
        was decided before the step, so an allow whose row cannot be written does
        not start the step: the request is refused with the ledger named, because
        the alternative is a tool that ran with nothing to show it was authorised.
        """
        try:
            if self._ledger_store is None:
                self._ledger_store = asset_ledger.store_from_env()
            row = asset_ledger.record(
                self._ledger_store, program, target,
                verdict=verdict, sentence=sentence, reason=reason,
            )
            self.fields.setdefault("asset_ledger", {
                "recorded": True, "first_seen": row.get("first_seen"),
                "verdict": row.get("verdict"),
            })
        except Exception as exc:  # noqa: BLE001 - a refusal's record must not stop the route
            detail = "%s: %s" % (type(exc).__name__, str(exc)[:160])
            self.fields["asset_ledger"] = {"recorded": False, "error": detail}
            if verdict == asset_ledger.ALLOWED:
                raise ApiDenied(
                    "not_configured",
                    "The asset ledger could not record this target, so the step did not "
                    "start and nothing ran. %s" % detail,
                    503,
                    {"reason": "asset_ledger_unavailable", "ledger": detail},
                ) from exc

    def authorize(
        self,
        program: str,
        target: str,
        declared_entry: Optional[Any] = None,
        hackerone: Optional[Any] = None,
        allow_attested: bool = False,
        strict: bool = False,
        tool_class: str = "automated",
        source: str = "",
    ) -> Authorization:
        """Check the target under a program, then apply that program's limit.

        With a committed scope file for the program the check is verified
        against it. Without one, the caller's declared scope entry is checked
        and recorded as attested, naming this caller's key label.
        """
        if self.engagements is None:
            raise ApiDenied(
                "not_configured",
                "Scope storage is unavailable on this deployment.",
                503,
            )
        try:
            authorization = self.engagements.authorize(
                program,
                target,
                declared_entry,
                self.key_label,
                hackerone=hackerone,
                allow_attested=allow_attested,
                strict=strict,
                tool_class=tool_class,
                source=source,
            )
        except ScopeDenied as denied:
            # A missing or malformed declaration is a bad request; a target that
            # does not match an authorised entry is a refusal.
            self._record_asset(program, target, asset_ledger.REFUSED,
                               sentence=denied.message, reason=denied.reason)
            bad_request = denied.reason in (
                "scope_entry_required",
                "invalid_scope_entry",
                "invalid_program",
                "program_scope_required",
            )
            if denied.reason in (
                "hackerone_unavailable",
                "hackerone_credentials_rejected",
                "intigriti_unavailable",
                "intigriti_credentials_rejected",
            ):
                raise ApiDenied(
                    "upstream_unavailable",
                    denied.message,
                    502,
                    {"reason": denied.reason},
                )
            raise ApiDenied(
                "invalid_request" if bad_request else "scope_denied",
                denied.message,
                400 if bad_request else 403,
                {"reason": denied.reason}, party=PROGRAM_SCOPE,
            )
        except ScopeError as exc:
            raise ApiDenied("invalid_target", str(exc), 400, {"reason": "invalid_target"})
        self._record_asset(program, target, asset_ledger.ALLOWED)
        if authorization.program in self.authorized_programs:
            # One request, one hit per program, however many targets it names.
            self.authorization = authorization
            return authorization
        allowed, _remaining, retry_after = LIMITER.hit(
            "%s|program:%s" % (self.caller_id, authorization.program),
            authorization.rate_limit_per_minute,
        )
        if not allowed:
            raise ApiDenied(
                "rate_limited",
                "Rate limit reached: this app allows %d scan%s per minute per program "
                "for this key, and the window clears in %d second%s. This is this app's "
                "own limit, not HackerOne's."
                % (
                    authorization.rate_limit_per_minute,
                    "" if authorization.rate_limit_per_minute == 1 else "s",
                    retry_after,
                    "" if retry_after == 1 else "s",
                ),
                429,
                {
                    "retry_after_seconds": retry_after,
                    "limit_per_minute": authorization.rate_limit_per_minute,
                },
                {"Retry-After": str(retry_after)}, party=APP_GUARD,
            )
        self.authorized_programs.add(authorization.program)
        self.authorization = authorization
        return authorization

    def respond(
        self,
        *,
        status: str = contract.STATUS_OK,
        result: Any = None,
        error: Optional[Dict[str, Any]] = None,
        http_status: int = 200,
        extra: Optional[Dict[str, Any]] = None,
        headers: Optional[Dict[str, str]] = None,
    ):
        payload = contract.envelope(
            scan_id=self.scan_id,
            started_at=self.started_at,
            tool_id=self.tool_id,
            tool_version=self.tool_version,
            status=status,
            result=result,
            error=error,
            authorization=self.authorization.as_dict() if self.authorization else None,
            extra=extra,
        )
        response = jsonify(payload)
        response.status_code = http_status
        for name, value in (headers or {}).items():
            response.headers[name] = value
        return response

    def deny(self, denied: ApiDenied):
        return self.respond(
            status=contract.status_for_http(denied.http_status),
            error=contract.error(denied.code, denied.message, denied.detail or None),
            http_status=denied.http_status,
            headers=denied.headers,
        )


def _start_call(authenticated: bool, caller_id: str) -> ApiCall:
    return ApiCall(
        scan_id=contract.new_scan_id(),
        started_at=contract.utc_now(),
        caller_id=caller_id,
        authenticated=authenticated,
    )


def _authenticate(key_store: Optional[KeyStore], access: Optional[AccessControl] = None) -> str:
    """Resolve the presented key to a caller label.

    Returns the caller id used for rate limiting. Fails closed: no key file, no
    active key, an unknown key and a revoked key all stop the request.

    With an access layer, the caller's stored status is checked too, so a
    suspension recorded a minute ago is in force on the next request rather
    than at the next deploy. The resolved caller is left on ``g`` for the
    route to read its plan.
    """
    if key_store is None:
        raise ApiDenied(
            "not_configured",
            "Tool execution is disabled on this deployment: no API key store is configured.",
            503,
            {"reason": "api_key_store_missing"},
        )
    if not key_store.active_keys:
        raise ApiDenied(
            "not_configured",
            "Tool execution is disabled on this deployment: config/api_keys.json "
            "holds no active key. Issue one with scripts/add_key.py.",
            503,
            {"reason": "no_active_api_keys"},
        )
    supplied = request.headers.get(API_KEY_HEADER, "")
    if not supplied:
        header = request.headers.get("Authorization", "")
        if header.lower().startswith("bearer "):
            supplied = header[7:].strip()
    if not supplied:
        raise ApiDenied("unauthorized", "Missing API key.", 401, party=APP_GUARD)
    if access is not None:
        try:
            caller = access.authenticate(supplied, key_store)
        except AccessError as exc:
            raise ApiDenied(
                exc.code,
                exc.message,
                exc.http_status,
                {"reason": exc.reason} if exc.reason else None, party=APP_GUARD if exc.code in PARTY_REQUIRED_CODES else None,
            )
        g.arsenal_caller = caller
        return "key:" + caller.label
    label = key_store.lookup(supplied)
    if label is None:
        raise ApiDenied("unauthorized", "Unknown or revoked API key.", 401, party=APP_GUARD)
    return "key:" + label


def _request_target() -> Optional[str]:
    """The target this request named, for the usage record.

    Read from the body the request already carries. A route that keeps its
    target elsewhere records none rather than a guess, because a usage line
    naming the wrong target is worse than one naming none.
    """
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return None
    direct = body.get("target")
    if isinstance(direct, str) and direct.strip():
        return direct.strip()
    targets = body.get("targets")
    if isinstance(targets, list) and targets:
        first = targets[0]
        if isinstance(first, str) and first.strip():
            return first.strip()
    argv = body.get("args")
    if isinstance(argv, list):
        for item in argv:
            if isinstance(item, str) and item.strip() and not item.startswith("-"):
                return item.strip()
    return None


def _refund_unstarted(call: "ApiCall") -> None:
    """Give back the scan a costly request spent when no tool started.

    The quota is charged on admission, before the route body runs, because that is
    the only place every costly route passes through. A refusal from a gate in
    front of the run - the scope check, the program's rule, the identification
    answer, the class filter - means no tool reached anything, and a counter that
    bills it measures requests rather than scans. Nine refusals billed nine scans
    before this existed.

    A refusal here is swallowed and the charge stands: a refund that turns a
    refused request into an error would be worse than the charge.
    """
    if getattr(call, "run_started", False):
        return
    if not getattr(call, "quota_status", None):
        return
    try:
        refunded = quota.QUOTA.refund(call.account_id, call.numbers["daily_quota"])
    except Exception:  # noqa: BLE001 - see the docstring
        return
    if refunded:
        call.quota_status = refunded


def _record_refusal(call: "ApiCall", denied: "ApiDenied") -> None:
    """One usage entry for an authenticated call that was refused.

    A refused call is the one an owner most needs to be able to answer for: it
    is a key that tried something. Written once per request, and never when the
    call already left a run entry, so one call is one line.
    """
    label = str(getattr(call, "key_label", "") or "").strip()
    if not label or (call.fields or {}).get("usage_recorded"):
        return
    try:
        from engine import usage

        usage.Usage().record(
            kind="refused", label=label, caller_id=call.caller_id,
            route=request.endpoint,
            tool=getattr(call, "tool_id", None)
            or (request.view_args or {}).get("tool_id"),
            target=_request_target(),
            outcome=(denied.detail or {}).get("reason") or denied.code,
            http_status=denied.http_status, scan_id=call.scan_id,
        )
        call.fields["usage_recorded"] = True
    except Exception:  # noqa: BLE001 - recording never fails a request
        pass


def numbers_for(caller: Any, access: Optional[AccessControl]) -> Dict[str, Any]:
    """The numbers in force for this request: the caller's, or the deployment's.

    One function answers this for the limiter, for the quota and for the settings
    panel, so a number a caller is shown and a number a caller is held to cannot
    come from two places.
    """
    if caller is not None and access is not None:
        try:
            return access.limits_for(caller)
        except Exception:  # noqa: BLE001 - a broken plan record must not 500 a request
            pass
    return limits.deployment_numbers(global_limit(), costly_quota(), costly_concurrency())


def _limited(
    call: "ApiCall",
    numbers: Dict[str, Any],
    *,
    blocking: str,
    rate_retry: int = 0,
    quota_status: Optional[Dict[str, Any]] = None,
    concurrency: Optional[Dict[str, Any]] = None,
) -> ApiDenied:
    """A 429 that names the latest moment the caller may come back.

    Every cause that is blocking is listed with its own time, and both the header and
    ``retry_after_seconds`` carry the latest of them: a caller told to come back at
    the earliest reset would be refused again, which is a false promise. Each time is
    the one its own counter produced - the quota's reset is the ledger's midnight, not
    "now plus a rounded number of seconds" - and the seconds are that counter's own
    count, so the time named and the seconds named cannot disagree.
    """
    moment = limits.utcnow()
    causes = []
    if blocking == "rate" and rate_retry:
        causes.append({
            "code": "rate_limited",
            "until": limits.format_utc(moment + timedelta(seconds=rate_retry)),
            "seconds": rate_retry,
            "what": "the %d-per-minute window opens" % numbers["rate_limit_per_minute"],
        })
    if quota_status is not None and quota_status.get("remaining", 1) <= 0:
        causes.append({
            "code": "quota_exhausted",
            "until": quota_status["resets_at"],
            "seconds": quota_status["resets_in_seconds"],
            "what": "the daily quota resets at 00:00 UTC",
        })
    if concurrency is not None:
        causes.append({
            "code": "concurrency_limited",
            "until": limits.format_utc(
                moment + timedelta(seconds=concurrency["slot_frees_in_seconds"])),
            "seconds": concurrency["slot_frees_in_seconds"],
            "what": "a slot frees, or its lease expires",
        })
    if not causes:
        causes.append({
            "code": blocking_code(blocking),
            "until": limits.format_utc(moment + timedelta(seconds=WINDOW_SECONDS)),
            "seconds": WINDOW_SECONDS,
            "what": "the window opens",
        })
    latest = max(causes, key=lambda cause: cause["seconds"])
    retry_after = latest["seconds"]
    detail: Dict[str, Any] = {
        "limit_per_minute": numbers["rate_limit_per_minute"],
        "window_seconds": WINDOW_SECONDS,
        "retry_after_seconds": retry_after,
        "retry_at": latest["until"],
        "blocking": causes,
        "daily_quota": numbers["daily_quota"],
        "max_concurrency": numbers["max_concurrency"],
        "limits_source": numbers.get("source"),
    }
    if quota_status is not None:
        detail["quota"] = quota_status
    if concurrency is not None:
        detail["concurrency"] = concurrency
    messages = {
        "rate": "Rate limit reached: this key allows %d requests a minute."
                % numbers["rate_limit_per_minute"],
        "quota": "Daily quota reached: this key allows %d costly operations a day, and "
                 "the day resets at 00:00 UTC." % numbers["daily_quota"],
        "concurrency": "Already running: this key allows %d costly operation%s at a time."
                       % (numbers["max_concurrency"],
                          "" if numbers["max_concurrency"] == 1 else "s"),
    }
    return ApiDenied(
        blocking_code(blocking),
        "%s Nothing was spent by this request. Try again in %d second%s, at %s."
        % (messages[blocking], retry_after, "" if retry_after == 1 else "s",
           latest["until"]),
        429,
        detail,
        {"Retry-After": str(retry_after)}, party=APP_GUARD if blocking_code(blocking) in PARTY_REQUIRED_CODES else None,
    )


def blocking_code(blocking: str) -> str:
    return {"rate": "rate_limited", "quota": "quota_exhausted",
            "concurrency": "concurrency_limited"}[blocking]


def _apply_rate_limit(call: "ApiCall", ceiling: int) -> None:
    """Count the request against the key and against the caller behind it.

    Two buckets, one ceiling. Issuing another key for the same caller does not add a
    window, because the second bucket is the caller and not the key.
    """
    moment = _monotonic()
    rate_retry = 0
    for bucket in ("key:%s" % call.key_label, "account:%s" % call.account_id):
        allowed, _remaining, retry_after = LIMITER.hit(bucket + "|minute", ceiling, now=moment)
        if not allowed:
            rate_retry = max(rate_retry, retry_after)
    if not rate_retry:
        return
    status = None
    if call.numbers is not None:
        try:
            status = quota.QUOTA.status(call.account_id, call.numbers["daily_quota"])
        except Exception:  # noqa: BLE001 - a counter that cannot be read is not the refusal
            status = None
    raise _limited(call, call.numbers, blocking="rate", rate_retry=rate_retry,
                   quota_status=status)


def _admit_costly(call: "ApiCall", numbers: Dict[str, Any]) -> None:
    """Spend the daily quota and hold a concurrency slot, or refuse before either.

    The order matters: the slot is taken before the quota is spent, and the quota is
    spent only once the operation is certain to start. A refusal at either step
    releases what it took, so a refused call leaves no trace on either counter.
    """
    ceiling = int(numbers["daily_quota"])
    status = quota.QUOTA.status(call.account_id, ceiling)
    if status["remaining"] <= 0:
        raise _limited(call, numbers, blocking="quota", quota_status=status)
    admitted, held = quota.CONCURRENCY.acquire(
        call.account_id, numbers["max_concurrency"], now=limits.utcnow().timestamp())
    if not admitted:
        raise _limited(call, numbers, blocking="concurrency", quota_status=status,
                       concurrency=held)
    call.slot_held = True
    spent, after = quota.QUOTA.consume(call.account_id, ceiling)
    if not spent:
        quota.CONCURRENCY.release(call.account_id)
        call.slot_held = False
        raise _limited(call, numbers, blocking="quota", quota_status=after)
    call.quota_status = after


def tool_route(
    store_factory: Callable[[], EngagementStore],
    key_store_factory: Callable[[], KeyStore],
    access_factory: Optional[Callable[[], AccessControl]] = None,
    *,
    costly: bool,
):
    """Decorator for routes that can start a tool: key, status, limits, scope store.

    ``costly`` is required and has no default. A route either runs a tool or a scan,
    which spends the caller's daily quota and holds a concurrency slot, or it does
    not. This build will not guess which one a new route is: a default would make the
    next route added costly or free by accident, and both mistakes are silent.
    """

    def decorator(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapper(*args: Any, **kwargs: Any):
            call = _start_call(authenticated=True, caller_id="anonymous")
            try:
                key_store = key_store_factory()
                access = access_factory() if access_factory is not None else None
                call.caller_id = _authenticate(key_store, access)
                call.key_label = call.caller_id.split(":", 1)[1]
                # The label a key runs under, for engine code that starts a tool of
                # its own: the pipeline asks the same question this route asked.
                from engine import ops as ops_model
                ops_model.set_current_label(call.key_label)
                caller = getattr(g, "arsenal_caller", None)
                call.account_id = caller.account_id if caller is not None else call.caller_id
                call.engagements = store_factory()
                call.numbers = numbers_for(caller, access)
                _apply_rate_limit(call, call.numbers["rate_limit_per_minute"])
                if costly:
                    _admit_costly(call, call.numbers)
            except ApiDenied as denied:
                return call.deny(denied)
            g.api_call = call
            try:
                return view(*args, **kwargs)
            except ApiDenied as denied:
                _record_refusal(call, denied)
                _refund_unstarted(call)
                return call.deny(denied)
            finally:
                # Released on every way out of the view: a return, a refusal, a raised
                # fault, and a timeout that the runner turned into a response. A slot
                # released only on success is a slot a failing tool holds forever.
                if call.slot_held:
                    quota.CONCURRENCY.release(call.account_id)
                    call.slot_held = False

        return wrapper

    return decorator


def open_route(limit: Optional[int] = None):
    """Decorator for routes that never start a tool. Per-IP limit only."""

    def decorator(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapper(*args: Any, **kwargs: Any):
            call = _start_call(authenticated=False, caller_id="ip:" + _hash_caller(client_ip()))
            allowed, _remaining, retry_after = LIMITER.hit(
                "%s|open" % call.caller_id, limit or global_limit() * 4
            )
            if not allowed:
                return call.deny(
                    ApiDenied(
                        "rate_limited",
                        "Rate limit reached. Wait before sending more requests.",
                        429,
                        {"retry_after_seconds": retry_after},
                        {"Retry-After": str(retry_after)}, party=APP_GUARD,
                    )
                )
            g.api_call = call
            try:
                return view(*args, **kwargs)
            except ApiDenied as denied:
                return call.deny(denied)

        return wrapper

    return decorator


def current_call() -> ApiCall:
    return g.api_call


def form_route(bucket: str = "access-request"):
    """Decorator for a public form that writes a record and nothing else.

    No key is involved: these forms are for people who do not have one yet. Two limits
    apply, both per address: the shared per-minute one, and a slower window on this route
    because it writes a record. `bucket` keeps two forms from spending each other's window.
    The route never runs a tool, so a request cannot become a scan.
    """

    def decorator(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapper(*args: Any, **kwargs: Any):
            call = _start_call(authenticated=False, caller_id="ip:" + _hash_caller(client_ip()))
            for limiter, limit in (
                (LIMITER, global_limit() * 4),
                (FORM_LIMITER, FORM_LIMIT_PER_WINDOW),
            ):
                allowed, _remaining, retry_after = limiter.hit(
                    "%s|%s" % (call.caller_id, bucket), limit
                )
                if not allowed:
                    return call.deny(
                        ApiDenied(
                            "rate_limited",
                            "Too many requests from this address. Wait and try again.",
                            429,
                            {"retry_after_seconds": retry_after, "limit": limit},
                            {"Retry-After": str(retry_after)}, party=APP_GUARD,
                        )
                    )
            g.api_call = call
            try:
                return view(*args, **kwargs)
            except ApiDenied as denied:
                return call.deny(denied)

        return wrapper

    return decorator


def admin_route():
    """Decorator for the admin routes: one secret, compared in constant time.

    The secret comes from ARSENAL_ADMIN_SECRET and is never in the repository,
    the state document or a response. Unset or too short means the whole admin
    surface answers 503 and issues nothing. Failures are counted against the
    caller's address so the secret cannot be guessed at speed.
    """

    def decorator(view: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(view)
        def wrapper(*args: Any, **kwargs: Any):
            call = _start_call(authenticated=False, caller_id="admin:" + _hash_caller(client_ip()))
            secret = admin_secret()
            if secret is None:
                return call.deny(
                    ApiDenied(
                        "not_configured",
                        "The admin view is disabled: %s is not set, or is shorter than "
                        "%d characters." % (ADMIN_SECRET_ENV, MIN_ADMIN_SECRET_LENGTH),
                        503,
                        {"reason": "admin_secret_missing"},
                    )
                )
            allowed, _remaining, retry_after = LIMITER.hit(
                "%s|admin-requests" % call.caller_id, ADMIN_REQUESTS_PER_MINUTE
            )
            if not allowed:
                return call.deny(
                    ApiDenied(
                        "rate_limited",
                        "Too many admin requests. Wait a moment and try again.",
                        429,
                        {"retry_after_seconds": retry_after},
                        {"Retry-After": str(retry_after)}, party=APP_GUARD,
                    )
                )
            supplied = request.headers.get(ADMIN_HEADER, "")
            if not supplied or not hmac.compare_digest(
                supplied.strip().encode("utf-8"), secret.encode("utf-8")
            ):
                allowed, _remaining, retry_after = LIMITER.hit(
                    "%s|admin" % call.caller_id, ADMIN_LIMIT_PER_MINUTE
                )
                if not allowed:
                    return call.deny(
                        ApiDenied(
                            "rate_limited",
                            "Too many admin attempts. Wait before trying again.",
                            429,
                            {"retry_after_seconds": retry_after},
                            {"Retry-After": str(retry_after)}, party=APP_GUARD,
                        )
                    )
                return call.deny(
                    ApiDenied(
                        "unauthorized",
                        "The admin secret is missing or wrong.",
                        401,
                        {"reason": "admin_secret_wrong"}, party=APP_GUARD,
                    )
                )
            g.api_call = call
            try:
                return view(*args, **kwargs)
            except ApiDenied as denied:
                return call.deny(denied)

        return wrapper

    return decorator


#: The only keys `/api/health` may answer with. `tests/test_health_counts_only.py`
#: asserts the response carries exactly these and nothing else, so a field added
#: here is a decision rather than a side effect of calling a summary method.
HEALTH_CONFIG_KEYS = (
    "auth_configured",
    "api_keys",
    "rate_limit_per_minute",
    "costly",
    "engagements",
)


def public_config_summary(store: EngagementStore, key_store: KeyStore) -> Dict[str, Any]:
    """What /api/health may say: counts, and nothing that names a key or a program.

    This used to return `key_store.summary()` and `store.summary()` under a
    docstring promising "no key, no hash, no scope values". The summaries carried
    the active keys' labels and the engagement program handles and URLs, so the
    docstring was wrong and the endpoint published them to anyone who asked. The
    admin surface keeps the labels, where an operator acts on them; the public
    endpoint answers counts.
    """
    return {
        "auth_configured": bool(key_store.active_keys),
        "api_keys": key_store.counts(),
        "rate_limit_per_minute": global_limit(),
        "costly": {
            "daily_quota": costly_quota(),
            "max_concurrency": costly_concurrency(),
            "lease_seconds": lease_seconds(),
        },
        "engagements": store.counts(),
    }
