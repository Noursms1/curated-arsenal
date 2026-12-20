# -*- coding: utf-8 -*-
"""Is the credential alive, before a run spends anything on it?

A dead token and a clean target produce the same empty result set, and that is the
clean-negative defect one level up: every run made with a rejected credential would
read as "no findings" instead of "we were not allowed to ask". So a run that has
credentials checks them first, with one cheap authenticated request, and a 401 is
reported as a rejection rather than as silence.

A token that is merely absent is not a failure: it means the run is in attested
mode, and that is a different state with its own name.
"""
from __future__ import annotations

import os
import time
from typing import Any, Callable, Dict, Optional

TOKEN_PAGE = "https://hackerone.com/settings/api_token/edit"
ROTATION_DAYS_ENV = "ARSENAL_HACKERONE_ROTATION_DAYS"
DEFAULT_ROTATION_DAYS = 30

OK = "ok"
MISSING = "missing"
REJECTED = "rejected"
UNVERIFIED = "unverified"

PROBE_PATH = "/hackers/programs"
PROBE_QUERY = "?page%5Bsize%5D=1"


def rotation_days() -> int:
    raw = os.environ.get(ROTATION_DAYS_ENV, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_ROTATION_DAYS
    return value if value > 0 else DEFAULT_ROTATION_DAYS


def _default_probe(username: str, token: str) -> int:
    """One authenticated request, and its status. The token is never logged."""
    import requests
    from engine import hackerone_api

    response = requests.get(
        hackerone_api.API_ROOT + PROBE_PATH + PROBE_QUERY,
        auth=(username.strip(), token.strip()),
        headers={"Accept": "application/json"},
        timeout=hackerone_api.TIMEOUT_SECONDS,
    )
    return getattr(response, "status_code", 0)


def check(
    username: Optional[str],
    token: Optional[str],
    *,
    probe: Optional[Callable[[str, str], int]] = None,
    last_verified: Optional[str] = None,
    now: Optional[float] = None,
) -> Dict[str, Any]:
    """The credential's state, with what a caller needs to act on it."""
    result: Dict[str, Any] = {
        "state": MISSING,
        "detail": "no HackerOne credential is set; the run is in attested mode",
        "token_page": TOKEN_PAGE,
        "rotation_days": rotation_days(),
    }
    if not username or not token:
        return result

    status = 0
    try:
        status = (probe or _default_probe)(username, token)
    except Exception as exc:  # the network, not the credential
        result.update(state=UNVERIFIED,
                      detail="the credential could not be checked: %s" % exc)
        return result

    if status in (401, 403):
        result.update(
            state=REJECTED,
            detail=("the HackerOne credential was rejected (HTTP %d). This is not an empty "
                    "result: nothing was asked of the API. Rotate the token at %s and set "
                    "%s / %s again." % (status, TOKEN_PAGE,
                                        "HACKERONE_API_USERNAME", "HACKERONE_API_TOKEN")),
            http_status=status,
        )
        return result

    if status != 200:
        result.update(state=UNVERIFIED, http_status=status,
                      detail="the credential check answered HTTP %d, which is neither a "
                             "rejection nor a pass" % status)
        return result

    result.update(state=OK, http_status=status, detail="the credential is accepted")
    if last_verified:
        age = _age_days(last_verified, now)
        if age is not None:
            result["last_verified"] = last_verified
            result["age_days"] = age
            if age >= rotation_days():
                result["rotation_due"] = True
                result["detail"] = ("the credential is accepted, and it was last rotated %d "
                                    "days ago. Rotate it at %s" % (age, TOKEN_PAGE))
    return result


def _age_days(stamp: str, now: Optional[float]) -> Optional[int]:
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d"):
        try:
            then = time.mktime(time.strptime(stamp[:19], fmt))
        except ValueError:
            continue
        return int(((now if now is not None else time.time()) - then) // 86400)
    return None
