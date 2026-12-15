# -*- coding: utf-8 -*-
"""Per-engagement scope store: one scope file per HackerOne program.

An engagement is a program whose scope was stored once, either pasted in by
the owner or pulled from the HackerOne API with a token (engine.hackerone).
Every scan names a program; the target must match an entry stored for that
program, or the scan is refused before a tool starts.

Layout: one JSON file per program under data/engagements/ (directory
configurable with ARSENAL_ENGAGEMENTS_DIR). The file name is a slug of the
program handle.

    {
      "program": "example-program",
      "program_name": "Example Program",
      "program_url": "https://hackerone.com/example-program",
      "source": "manual",                  # manual | hackerone_api
      "stored_at": "2026-12-15T18:00:00.000Z",
      "rate_limit_per_minute": 4,
      "assets": [
        {"type": "exact", "value": "api.example.com"},
        {"type": "wildcard", "value": "*.example.com"}
      ],
      "out_of_scope": [{"type": "exact", "value": "blog.example.com"}]
    }

On a read-only or serverless filesystem, point ARSENAL_ENGAGEMENTS_DIR at a
writable path (for example /tmp/arsenal-engagements). Scope stored there is
lost when the instance recycles, so a real deployment should back it with
durable storage; see docs/SECURITY.md.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit

from . import contract
from .scope import (
    Asset,
    Authorization,
    DEFAULT_RATE_LIMIT,
    ScopeDenied,
    ScopeError,
    extract_host,
    first_match,
    parse_assets,
)

ENGAGEMENTS_DIR_ENV = "ARSENAL_ENGAGEMENTS_DIR"
DEFAULT_ENGAGEMENTS_DIR = os.path.join("data", "engagements")
MIN_REFRESH_SECONDS_ENV = "ARSENAL_ENGAGEMENT_REFRESH_SECONDS"
DEFAULT_MIN_REFRESH_SECONDS = 3600
PROGRAM_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
HACKERONE_HOSTS = ("hackerone.com", "www.hackerone.com")


class EngagementError(Exception):
    """A malformed engagement record or program identifier."""


def normalise_program(raw: Any) -> str:
    """'Example-Program' or 'https://hackerone.com/example-program' -> handle."""
    if not isinstance(raw, str):
        raise EngagementError("program must be a string")
    value = raw.strip()
    if not value:
        raise EngagementError("program is required")
    if "://" in value or value.startswith("hackerone.com/"):
        url = value if "://" in value else "https://" + value
        parts = urlsplit(url)
        if parts.hostname not in HACKERONE_HOSTS:
            raise EngagementError("program URL must be on hackerone.com")
        segments = [segment for segment in parts.path.split("/") if segment]
        if not segments:
            raise EngagementError("program URL has no handle")
        value = segments[0]
    value = value.strip().lower().strip("/")
    if value.startswith("@"):
        value = value[1:]
    if not PROGRAM_RE.match(value):
        raise EngagementError(
            "program handle may contain only letters, digits, dot, dash and underscore"
        )
    return value


@dataclass
class Engagement:
    program: str
    program_name: str = ""
    program_url: Optional[str] = None
    source: str = "manual"
    stored_at: str = ""
    rate_limit_per_minute: int = DEFAULT_RATE_LIMIT
    assets: List[Asset] = field(default_factory=list)
    out_of_scope: List[Asset] = field(default_factory=list)

    def as_record(self) -> Dict[str, Any]:
        return {
            "program": self.program,
            "program_name": self.program_name or self.program,
            "program_url": self.program_url,
            "source": self.source,
            "stored_at": self.stored_at,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "assets": [{"type": a.kind, "value": a.value} for a in self.assets],
            "out_of_scope": [{"type": a.kind, "value": a.value} for a in self.out_of_scope],
        }

    def summary(self) -> Dict[str, Any]:
        """Non-sensitive shape: no asset values."""
        return {
            "program": self.program,
            "program_name": self.program_name,
            "program_url": self.program_url,
            "source": self.source,
            "stored_at": self.stored_at,
            "rate_limit_per_minute": self.rate_limit_per_minute,
            "asset_count": len(self.assets),
            "out_of_scope_count": len(self.out_of_scope),
        }

    @classmethod
    def from_record(cls, record: Dict[str, Any]) -> "Engagement":
        if not isinstance(record, dict):
            raise EngagementError("engagement must be a JSON object")
        program = normalise_program(record.get("program"))
        rate = record.get("rate_limit_per_minute", DEFAULT_RATE_LIMIT)
        try:
            rate = int(rate)
        except (TypeError, ValueError):
            raise EngagementError("rate_limit_per_minute must be an integer")
        if rate < 1:
            raise EngagementError("rate_limit_per_minute must be at least 1")
        assets = parse_assets(record.get("assets"))
        if not assets:
            raise EngagementError("engagement has no in-scope assets")
        return cls(
            program=program,
            program_name=str(record.get("program_name") or program),
            program_url=record.get("program_url"),
            source=str(record.get("source") or "manual"),
            stored_at=str(record.get("stored_at") or ""),
            rate_limit_per_minute=rate,
            assets=assets,
            out_of_scope=parse_assets(record.get("out_of_scope")),
        )


class EngagementStore:
    """Reads and writes one scope file per program."""

    def __init__(self, directory: Optional[str] = None, base_dir: Optional[str] = None):
        base = os.path.abspath(base_dir or os.getcwd())
        configured = directory or os.environ.get(ENGAGEMENTS_DIR_ENV) or DEFAULT_ENGAGEMENTS_DIR
        self.directory = configured if os.path.isabs(configured) else os.path.join(base, configured)
        self._lock = threading.Lock()

    # -- storage ---------------------------------------------------------
    def path_for(self, program: str) -> str:
        handle = normalise_program(program)
        return os.path.join(self.directory, handle + ".json")

    def ensure_directory(self) -> str:
        os.makedirs(self.directory, exist_ok=True)
        return self.directory

    def get(self, program: str) -> Optional[Engagement]:
        try:
            path = self.path_for(program)
        except EngagementError:
            return None
        if not os.path.isfile(path):
            return None
        try:
            with open(path, "r", encoding="utf-8") as handle:
                record = json.load(handle)
            return Engagement.from_record(record)
        except (OSError, ValueError, ScopeError, EngagementError):
            return None

    def save(self, engagement: Engagement) -> str:
        """Write an engagement atomically. Returns the file path."""
        with self._lock:
            self.ensure_directory()
            path = self.path_for(engagement.program)
            payload = json.dumps(engagement.as_record(), indent=2, ensure_ascii=False) + "\n"
            handle, temporary = tempfile.mkstemp(dir=self.directory, suffix=".tmp")
            try:
                with os.fdopen(handle, "w", encoding="utf-8") as stream:
                    stream.write(payload)
                os.replace(temporary, path)
            except OSError:
                try:
                    os.unlink(temporary)
                except OSError:
                    pass
                raise
            return path

    def delete(self, program: str) -> bool:
        try:
            path = self.path_for(program)
        except EngagementError:
            return False
        try:
            os.unlink(path)
            return True
        except OSError:
            return False

    def list(self) -> List[Engagement]:
        if not os.path.isdir(self.directory):
            return []
        found = []
        for name in sorted(os.listdir(self.directory)):
            if not name.endswith(".json"):
                continue
            engagement = self.get(name[:-5])
            if engagement is not None:
                found.append(engagement)
        return found

    def summary(self) -> Dict[str, Any]:
        engagements = self.list()
        return {
            "engagement_count": len(engagements),
            "configured": bool(engagements),
            "directory_writable": os.access(
                self.directory if os.path.isdir(self.directory) else os.path.dirname(self.directory) or ".",
                os.W_OK,
            ),
        }

    # -- authorisation ---------------------------------------------------
    def authorize(self, program: str, target: str) -> Authorization:
        """Match a target against the stored scope for one program."""
        try:
            handle = normalise_program(program)
        except EngagementError as exc:
            raise ScopeDenied("invalid_program", str(exc))
        engagement = self.get(handle)
        if engagement is None:
            raise ScopeDenied(
                "program_not_registered",
                "No stored scope for that program. Store its scope before scanning.",
            )
        host = extract_host(target)
        if first_match(engagement.out_of_scope, host) is not None:
            raise ScopeDenied(
                "out_of_scope",
                "Target is explicitly out of scope for this program.",
            )
        asset = first_match(engagement.assets, host)
        if asset is None:
            raise ScopeDenied(
                "not_in_scope",
                "Target does not match any in-scope asset stored for this program.",
            )
        return Authorization(
            program=engagement.program,
            program_name=engagement.program_name,
            asset=asset.label,
            asset_type=asset.kind,
            source=engagement.source,
            scope_stored_at=engagement.stored_at,
            rate_limit_per_minute=engagement.rate_limit_per_minute,
        )


def build_engagement(
    program: Any,
    assets: Any,
    out_of_scope: Any = None,
    program_name: Optional[str] = None,
    program_url: Optional[str] = None,
    rate_limit_per_minute: Any = None,
    source: str = "manual",
    stored_at: Optional[str] = None,
) -> Engagement:
    """Validate a caller-supplied scope into an Engagement."""
    handle = normalise_program(program)
    parsed_assets = parse_assets(assets)
    if not parsed_assets:
        raise EngagementError("assets must list at least one in-scope entry")
    rate = DEFAULT_RATE_LIMIT if rate_limit_per_minute is None else rate_limit_per_minute
    try:
        rate = int(rate)
    except (TypeError, ValueError):
        raise EngagementError("rate_limit_per_minute must be an integer")
    if rate < 1:
        raise EngagementError("rate_limit_per_minute must be at least 1")
    return Engagement(
        program=handle,
        program_name=program_name or handle,
        program_url=program_url,
        source=source,
        stored_at=stored_at or contract.isoformat(contract.utc_now()),
        rate_limit_per_minute=rate,
        assets=parsed_assets,
        out_of_scope=parse_assets(out_of_scope),
    )


def min_refresh_seconds() -> int:
    raw = os.environ.get(MIN_REFRESH_SECONDS_ENV, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_MIN_REFRESH_SECONDS
    return max(value, 0)


def seconds_since(stored_at: str) -> Optional[float]:
    if not stored_at:
        return None
    try:
        moment = datetime.strptime(stored_at, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        return None
    moment = moment.replace(tzinfo=contract.timezone.utc)
    return (contract.utc_now() - moment).total_seconds()
