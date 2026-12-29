# -*- coding: utf-8 -*-
"""The one rate number a run decides before it asks anything.

A policy states a rate per service. An estate is many hosts, and the number
that gets an account blocked is not the per-service one: it is the aggregate a
run produces across everything it touches. On this account the evidence is a
run of 73 requests across 75 hosts in about six minutes that got a temporary
block on another program, at roughly one host every five seconds - a pace well
under any per-second cap, and still enough to be stopped.

So the run does not read a rate and start. It computes one number for the whole
estate, from two inputs, before the first request:

    the policy's cap        what one service may receive, read from the
                            profile's own request_rate quote
    the breadth floor       one new host every ESTATE_MIN_SECONDS_PER_HOST
                            seconds, twice the spacing of the run above, so
                            this run is slower than the one that was blocked

and the smaller of the two is the number. For a policy that states five per
second that is 0.1 requests per second: one request every ten seconds, one new
host at a time. A policy that states no rate has no number, and a run without a
number does not start: a default here would be this app's rate sent under a
program's name.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Optional, Tuple

# Twice the spacing of the run that got an account temporarily blocked (73
# requests across 75 hosts in about six minutes). Being slower than a known-bad
# pace is the point; matching it is not a control.
ESTATE_MIN_SECONDS_PER_HOST = 10.0

RATE_RE = re.compile(
    r"(\d+(?:\.\d+)?)\s*(?:requests?|req/s|rps)?\s*(?:per|/|a|each)\s*(second|minute|hour|day)",
    re.I,
)
WINDOW_SECONDS = {"second": 1.0, "minute": 60.0, "hour": 3600.0, "day": 86400.0}


def cap_per_second(profile: Optional[Dict[str, Any]]) -> Tuple[Optional[float], Optional[str]]:
    """The policy's stated rate, as requests per second, and the sentence it came from.

    Read from the profile's request_rate entry only. A profile that states none
    returns None: the caller refuses rather than substituting this app's default,
    because a run paced at this app's default is a run that did not honour the
    program's rules.
    """
    from engine import program_profiles

    entry = program_profiles.field_of(profile, "request_rate") or {}
    if not entry:
        return None, None
    text = " ".join(str(entry.get(key) or "") for key in ("quote", "note"))
    found = RATE_RE.search(text)
    if not found:
        return None, None
    try:
        count = float(found.group(1))
    except (TypeError, ValueError):
        return None, None
    if count <= 0:
        return None, None
    unit = found.group(2).lower()
    return round(count / WINDOW_SECONDS[unit], 6), str(entry.get("quote") or entry.get("note") or "")


def rate_for(profile: Optional[Dict[str, Any]], planned_requests: int) -> Dict[str, Any]:
    """The estate's pace: one number, the plan it applies to, and the sentence.

    `planned_requests` is what the run intends to send to the program's own
    hosts - one root request per resolving host, before any of them is sent. The
    window is the consequence, not a target: it is what this pace costs for this
    plan, and the run records it so nobody has to infer it later.
    """
    planned = max(0, int(planned_requests or 0))
    cap, quote = cap_per_second(profile)
    if cap is None:
        return {
            "planned_requests": planned,
            "problems": [
                "the program's profile states no request rate, so this run has no number to pace "
                "itself by. A default rate here would be this app's rate sent under the program's "
                "name, so the run does not start."
            ],
            "quote": quote,
        }
    breadth = 1.0 / ESTATE_MIN_SECONDS_PER_HOST
    per_second = round(min(cap, breadth), 6)
    interval = round(1.0 / per_second, 3) if per_second else None
    window = round(planned * interval, 1) if interval else None
    return {
        "planned_requests": planned,
        "cap_per_second": cap,
        "per_second": per_second,
        "interval_seconds": interval,
        "window_seconds": window,
        "seconds_per_host_floor": ESTATE_MIN_SECONDS_PER_HOST,
        "basis": (
            "the smaller of the policy's %.4g request(s) per second, which is a per-service cap, "
            "and one new host every %.0f seconds, which is twice the spacing of the 73-request, "
            "75-host run that got an account temporarily blocked on another program"
            % (cap, ESTATE_MIN_SECONDS_PER_HOST)
        ),
        "quote": quote,
        "problems": [],
    }


def sentence(rate: Dict[str, Any]) -> str:
    """The rate as one line a run record can carry."""
    if rate.get("problems"):
        return str(rate["problems"][0])
    return (
        "%d request(s) planned at %.3g per second for the whole estate (one every %.3g s), a "
        "window of %.1f s; %s"
        % (
            rate.get("planned_requests") or 0,
            rate.get("per_second") or 0.0,
            rate.get("interval_seconds") or 0.0,
            rate.get("window_seconds") or 0.0,
            rate.get("basis") or "",
        )
    )
