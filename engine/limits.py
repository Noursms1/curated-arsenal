# -*- coding: utf-8 -*-
"""The numbers a key is held to: a per-minute rate, a daily quota, a concurrency ceiling.

There is no unset value here. A key without a ceiling is a key whose owner cannot
say what it may spend, and a null in that position has no meaning a caller can
plan around: it reads as "no limit" to whoever is refused and as "the deployment
default" to whoever wrote it. So every plan declares three positive integers, the
fallback plan declares the same three, and anything that would write a null is
refused before it reaches a document.

The three numbers answer three different questions, and the cost model keeps them
apart:

  * ``rate_limit_per_minute`` - how fast. A sliding sixty-second window, applied to
    every authenticated request, cheap or costly.
  * ``daily_quota`` - how much. Counted per UTC calendar day, spent by a costly
    operation at the moment it starts, and by nothing else. A sign-in check and a
    settings read are not costly, so they never spend it.
  * ``max_concurrency`` - how many at once. A costly operation holds a slot while it
    runs; over the ceiling the next one is refused rather than queued, because a
    queue on a serverless instance has no bounded wait and a caller waiting on one
    has been told nothing.

An exception is a declared number with a reason and an end date, never a null: the
same three integers, a sentence saying why, and the day it stops applying. Past that
day it is not consulted, and the plan's numbers are back in force.

Everything that reads a clock does so through one function per module, so a test can
move the clock and check the promise a refusal makes about time.
"""
from __future__ import annotations

import datetime
import re
from typing import Any, Dict, Optional

UTC = datetime.timezone.utc

# The sliding window every per-minute ceiling is measured over.
WINDOW_SECONDS = 60

# An exception's reason is a sentence, not a word: "busy" answers nobody's question
# when the exception comes up in a review a month later.
MIN_REASON_LENGTH = 10
MAX_REASON_LENGTH = 500

# An exception is temporary by construction. Ninety days is the outer bound this
# build will write; a longer arrangement is a plan, not an exception.
MAX_EXCEPTION_DAYS = 90

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

FIELDS = ("rate_limit_per_minute", "daily_quota", "max_concurrency")

# What a deployment without a readable plan still enforces: the free numbers, which
# are the most restrictive this build ships. A ceiling that fell back to "none"
# would be the null this module exists to remove.
FALLBACK_NUMBERS = {
    "rate_limit_per_minute": 10,
    "daily_quota": 100,
    "max_concurrency": 1,
}

SOURCE_PLAN = "plan"
SOURCE_EXCEPTION = "exception"
SOURCE_DECLARED = "declared"
SOURCE_DEPLOYMENT = "deployment"


class LimitError(ValueError):
    """A number that would be written is not a number this build accepts."""


def utcnow() -> datetime.datetime:
    """The one clock this module reads. A test moves it here, not at each call site."""
    return datetime.datetime.now(UTC)


def positive_int(value: Any, field_name: str, where: str = "") -> int:
    """A whole number of at least one, or a refusal that names the field.

    ``None`` is refused with its own sentence, because null is the value this whole
    module exists to keep out: a caller who reads "must be at least 1" for a null
    would go looking for a smaller number rather than for the missing one.
    """
    label = "%s%s" % (where + ": " if where else "", field_name)
    if value is None:
        raise LimitError(
            "%s is null. Null has no defined meaning here: declare a whole number of "
            "at least 1, or declare a temporary exception with a reason and an end "
            "date." % label
        )
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise LimitError("%s must be a whole number of at least 1, not %r." % (label, value))
    try:
        number = int(value)
    except (TypeError, ValueError):
        raise LimitError("%s must be a whole number of at least 1, not %r." % (label, value))
    if isinstance(value, str) and str(number) != value.strip():
        raise LimitError("%s must be a whole number of at least 1, not %r." % (label, value))
    if number < 1:
        raise LimitError("%s must be at least 1, not %d." % (label, number))
    return number


def quota_day(now: Optional[datetime.datetime] = None) -> str:
    """The UTC calendar day a quota is counted in. One day, one reset, no drifting."""
    moment = now or utcnow()
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).date().isoformat()


def quota_reset(now: Optional[datetime.datetime] = None) -> datetime.datetime:
    """The instant the next UTC day starts: 00:00:00Z after the day being counted."""
    moment = now or utcnow()
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    moment = moment.astimezone(UTC)
    return datetime.datetime.combine(
        moment.date() + datetime.timedelta(days=1), datetime.time(0, 0, 0), UTC
    )


def format_utc(moment: datetime.datetime) -> str:
    """The one timestamp shape this build writes: UTC, milliseconds, Z."""
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + \
        "%03dZ" % (moment.astimezone(UTC).microsecond // 1000)


def seconds_until(moment: datetime.datetime, now: Optional[datetime.datetime] = None) -> int:
    """Whole seconds from now to ``moment``, rounded up, never negative.

    Rounded up on purpose: a promise rounded down is a promise that fails when it is
    kept, and a caller who waits exactly as long as they were told and is refused
    again has been lied to.
    """
    current = now or utcnow()
    if current.tzinfo is None:
        current = current.replace(tzinfo=UTC)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=UTC)
    delta = (moment - current).total_seconds()
    if delta <= 0:
        return 0
    return int(delta) if delta == int(delta) else int(delta) + 1


def parse_end_date(value: Any, now: Optional[datetime.datetime] = None) -> str:
    """An exception's end date: a day, in the future, within the outer bound."""
    if not isinstance(value, str) or not ISO_DATE_RE.match(value.strip()):
        raise LimitError(
            "expires_at must be a date written YYYY-MM-DD, not %r. An exception "
            "without an end date is a permanent limit wearing a temporary name."
            % (value,)
        )
    text = value.strip()
    try:
        end = datetime.date.fromisoformat(text)
    except ValueError:
        raise LimitError("expires_at %r is not a real date." % text)
    today = (now or utcnow()).astimezone(UTC).date()
    if end <= today:
        raise LimitError(
            "expires_at %s is not in the future: an exception that has already ended "
            "is not one this build will write." % text
        )
    if (end - today).days > MAX_EXCEPTION_DAYS:
        raise LimitError(
            "expires_at %s is more than %d days away. An arrangement that long is a "
            "plan, not an exception." % (text, MAX_EXCEPTION_DAYS)
        )
    return text


def validate_exception(payload: Any, now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
    """The declared temporary numbers, or a refusal naming what is missing.

    Every field is required. A partial exception would fall back to a plan number
    silently, and "silently" is the property this build is trying to remove.
    """
    if not isinstance(payload, dict):
        raise LimitError("An exception is an object with three numbers, a reason and an end date.")
    numbers = {name: positive_int(payload.get(name), name, "exception") for name in FIELDS}
    reason = payload.get("reason")
    text = str(reason or "").strip()
    if len(text) < MIN_REASON_LENGTH:
        raise LimitError(
            "reason must say why the exception exists, in at least %d characters."
            % MIN_REASON_LENGTH
        )
    if len(text) > MAX_REASON_LENGTH:
        raise LimitError("reason is longer than %d characters." % MAX_REASON_LENGTH)
    expires_at = parse_end_date(payload.get("expires_at"), now=now)
    return dict(numbers, reason=text, expires_at=expires_at)


def exception_is_active(exception: Any, now: Optional[datetime.datetime] = None) -> bool:
    """Whether a stored exception still applies. Past its end date it is not read."""
    if not isinstance(exception, dict):
        return False
    end = exception.get("expires_at")
    if not isinstance(end, str) or not ISO_DATE_RE.match(end.strip()):
        return False
    try:
        end_date = datetime.date.fromisoformat(end.strip())
    except ValueError:
        return False
    return (now or utcnow()).astimezone(UTC).date() <= end_date


def resolve(
    plan: Any,
    exception: Any = None,
    declared: Any = None,
    now: Optional[datetime.datetime] = None,
) -> Dict[str, Any]:
    """The numbers in force for one key, in the order they win.

    An active exception first, then the numbers a key declared for itself, then the
    plan's. A plan record that carries no explicit number is refused rather than
    defaulted: the caller of this function is the rate limiter, and a limiter that
    guesses is the defect this module was written for.
    """
    record = plan if isinstance(plan, dict) else {}
    plan_id = str(record.get("id") or "").strip() or "unknown"
    numbers = {name: positive_int(record.get(name), name, "plan %s" % plan_id) for name in FIELDS}
    result: Dict[str, Any] = {
        "plan": plan_id,
        "plan_label": record.get("label") or plan_id.title(),
        "source": SOURCE_PLAN,
        "exception": None,
        "expires_at": None,
        "exception_expired": False,
    }
    result.update(numbers)
    if isinstance(declared, dict):
        result.update({name: positive_int(declared.get(name), name, "declared numbers")
                       for name in FIELDS})
        result["source"] = SOURCE_DECLARED
        result["declared_reason"] = declared.get("reason")
    if isinstance(exception, dict):
        if exception_is_active(exception, now=now):
            result.update({name: positive_int(exception.get(name), name, "exception")
                           for name in FIELDS})
            result["source"] = SOURCE_EXCEPTION
            result["expires_at"] = exception.get("expires_at")
            result["exception"] = dict(exception)
        else:
            result["exception_expired"] = True
            result["expired_exception"] = dict(exception)
    return result


def deployment_numbers(rate_limit_per_minute: int, daily_quota: int,
                       max_concurrency: int) -> Dict[str, Any]:
    """The numbers when no access layer resolved a plan: the deployment's own."""
    return {
        "plan": None,
        "plan_label": None,
        "source": SOURCE_DEPLOYMENT,
        "exception": None,
        "expires_at": None,
        "exception_expired": False,
        "rate_limit_per_minute": positive_int(rate_limit_per_minute, "rate_limit_per_minute",
                                              "deployment"),
        "daily_quota": positive_int(daily_quota, "daily_quota", "deployment"),
        "max_concurrency": positive_int(max_concurrency, "max_concurrency", "deployment"),
    }


def numbers_only(numbers: Dict[str, Any]) -> Dict[str, int]:
    """Just the three integers, for a caller that has already read the rest."""
    return {name: int(numbers[name]) for name in FIELDS}
