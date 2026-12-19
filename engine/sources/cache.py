# -*- coding: utf-8 -*-
"""What a source answered, kept with the date, so one bad afternoon is not an empty surface.

An archive answers differently every hour: on the same host in one session the
Wayback index timed out and then answered 200 URLs, and urlscan answered and
then refused. A surface found this morning is still a lead this afternoon, so an
answer that came back is kept with the day it came back, and a provider that is
down is filled in from that record - named as cached, with its date, never passed
off as a live answer.

Nothing here is durable by design: it is a file in a directory the deployment can
write, and a process that cannot write it loses the cache rather than the run.
"""
from __future__ import annotations

import json
import os
import tempfile
from typing import Any, Dict, Optional

ENV_DIR = "ARSENAL_CACHE_DIR"
DEFAULT_DIR = ".cache"
MAX_AGE_DAYS = 30


def location() -> str:
    """The directory answers are kept in: the configured one, or a writable default."""
    wanted = os.environ.get(ENV_DIR) or ""
    if wanted:
        try:
            os.makedirs(wanted, exist_ok=True)
            return wanted
        except OSError:
            pass
    for candidate in (
        os.path.join(tempfile.gettempdir(), "arsenal-cache"),
        os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))), DEFAULT_DIR),
    ):
        try:
            os.makedirs(candidate, exist_ok=True)
            probe = os.path.join(candidate, ".write-test")
            with open(probe, "w", encoding="utf-8") as handle:
                handle.write("ok")
            os.unlink(probe)
            return candidate
        except OSError:
            continue
    return ""


def _path(key: str) -> str:
    safe = "".join(character if character.isalnum() or character in "-._" else "_"
                   for character in str(key or ""))
    base = location()
    return os.path.join(base, "%s.json" % safe) if base else ""


def remember(key: str, payload: Dict[str, Any], *, at: str) -> bool:
    """Keep one answer with the day it arrived. A failed write is not an error."""
    path = _path(key)
    if not path:
        return False
    record = {"key": key, "at": at, "payload": payload}
    try:
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(record, handle)
        return True
    except OSError:
        return False


def recall(key: str, *, now: str, max_age_days: int = MAX_AGE_DAYS) -> Optional[Dict[str, Any]]:
    """The last kept answer for this key, with its date, if it is still fresh."""
    path = _path(key)
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, "r", encoding="utf-8") as handle:
            record = json.load(handle)
    except (OSError, ValueError):
        return None
    if not isinstance(record, dict) or not isinstance(record.get("payload"), dict):
        return None
    at = str(record.get("at") or "")
    if not at:
        return None
    age = _days_between(at, now)
    if age is None or age > max_age_days:
        return None
    return {"at": at, "age_days": age, "payload": record["payload"]}


def _days_between(earlier: str, later: str) -> Optional[float]:
    from datetime import datetime, timezone

    def parse(value: str) -> Optional[datetime]:
        text = str(value or "").strip().replace("Z", "+00:00")
        try:
            stamp = datetime.fromisoformat(text)
        except ValueError:
            return None
        return stamp if stamp.tzinfo else stamp.replace(tzinfo=timezone.utc)

    first, second = parse(earlier), parse(later)
    if first is None or second is None:
        return None
    return abs((second - first).total_seconds()) / 86400.0
