# -*- coding: utf-8 -*-
"""Pull a program's structured scope from the HackerOne API, with a short cache.

Used when the caller supplies HackerOne API credentials with the request. The
credentials travel in request headers, are used once for that lookup, are never
written anywhere, and are never included in a response, a log line or the run
record. Nothing in this module logs.

HackerOne's API only returns the structured scope of programs the account is a
member of, so an account that is not in a program gets the same answer as a
program that does not exist. That limit is real and the docs say so.

Cache: one entry per (account, program) for a short window, so a burst of scans
against one program makes one lookup rather than one per request.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from . import contract
from .scope import Asset, normalise_host

API_ROOT = "https://api.hackerone.com/v1"
SCOPES_PATH = "/hackers/programs/%s/structured_scopes"
CACHE_SECONDS_ENV = "ARSENAL_HACKERONE_CACHE_SECONDS"
DEFAULT_CACHE_SECONDS = 300
MAX_CACHE_ENTRIES = 128
MAX_PAGES = 3
PAGE_SIZE = 100
TIMEOUT_SECONDS = 15

USERNAME_HEADER = "X-HackerOne-Username"
TOKEN_HEADER = "X-HackerOne-Token"

# HackerOne asset types that name a host this app can check a target against.
HOST_ASSET_TYPES = {
    "URL": "exact",
    "DOMAIN": "exact",
    "WILDCARD": "wildcard",
    "IP_ADDRESS": "cidr",
}


class HackerOneError(Exception):
    """A lookup that did not produce a usable scope. Never carries credentials."""


class HackerOneCredentialsRejected(HackerOneError):
    """HackerOne refused the credentials."""


class HackerOneUnavailable(HackerOneError):
    """HackerOne could not be reached, or the program is not visible to us."""


@dataclass(frozen=True)
class ProgramScope:
    program: str
    assets: List[Asset] = field(default_factory=list)
    out_of_scope: List[Asset] = field(default_factory=list)
    fetched_at: str = ""

    def as_summary(self) -> Dict[str, Any]:
        return {
            "program": self.program,
            "asset_count": len(self.assets),
            "out_of_scope_count": len(self.out_of_scope),
            "fetched_at": self.fetched_at,
        }


class ScopeCache:
    """A tiny TTL cache, keyed by account and program."""

    def __init__(self, seconds: Optional[int] = None, max_entries: int = MAX_CACHE_ENTRIES):
        self.seconds = cache_seconds() if seconds is None else seconds
        self.max_entries = max_entries
        self._entries: Dict[str, Tuple[float, ProgramScope]] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Optional[ProgramScope]:
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return None
            stored_at, scope = entry
            if time.monotonic() - stored_at > self.seconds:
                self._entries.pop(key, None)
                return None
            return scope

    def set(self, key: str, scope: ProgramScope) -> None:
        with self._lock:
            if len(self._entries) >= self.max_entries:
                self._entries.clear()
            self._entries[key] = (time.monotonic(), scope)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()


def cache_seconds() -> int:
    raw = os.environ.get(CACHE_SECONDS_ENV, "")
    try:
        value = int(raw)
    except (TypeError, ValueError):
        return DEFAULT_CACHE_SECONDS
    return value if value >= 0 else DEFAULT_CACHE_SECONDS


CACHE = ScopeCache()


def credentials_present(username: Optional[str], token: Optional[str]) -> bool:
    return bool((username or "").strip() and (token or "").strip())


def parse_assets(payload: Dict[str, Any]) -> Tuple[List[Asset], List[Asset]]:
    """Split a structured_scopes page into in-scope and out-of-scope assets."""
    in_scope: List[Asset] = []
    out_of_scope: List[Asset] = []
    for item in payload.get("data", []) or []:
        attributes = item.get("attributes", {}) or {}
        raw_type = str(attributes.get("asset_type") or "").upper()
        identifier = str(attributes.get("asset_identifier") or "").strip()
        if not identifier or raw_type not in HOST_ASSET_TYPES:
            continue
        kind = HOST_ASSET_TYPES[raw_type]
        try:
            if kind == "wildcard":
                asset = Asset("wildcard", normalise_host(identifier.lstrip("*.")))
            elif kind == "cidr":
                asset = (
                    Asset("cidr", identifier)
                    if "/" in identifier
                    else Asset("exact", identifier)
                )
            else:
                value = identifier
                host = (urlsplit(value).hostname or "") if "://" in value else value.split("/")[0]
                if not host:
                    continue
                asset = Asset("exact", normalise_host(host))
        except Exception:  # noqa: BLE001 - skip an entry we cannot parse
            continue
        target = in_scope if attributes.get("eligible_for_submission") is not False else out_of_scope
        if all(existing.label != asset.label for existing in target):
            target.append(asset)
    return in_scope, out_of_scope


ME_PATH = "/hackers/me"


def fetch_identity(username: str, token: str, *, timeout: int = TIMEOUT_SECONDS) -> Dict[str, str]:
    """Who HackerOne says these credentials belong to.

    Used when someone saves credentials in the panel: an identity check answers
    in one call whether the token is real, instead of waiting for a scan to come
    back attested. Raises HackerOneCredentialsRejected or HackerOneUnavailable,
    and neither message carries the credentials.
    """
    try:
        import requests
    except ImportError:  # pragma: no cover - requests is a hard dependency
        raise HackerOneUnavailable("The HTTP client is not available on the server.")

    try:
        response = requests.get(
            API_ROOT + ME_PATH,
            auth=(username.strip(), token.strip()),
            headers={"Accept": "application/json"},
            timeout=timeout,
        )
    except Exception:  # noqa: BLE001 - the message must carry no request detail
        raise HackerOneUnavailable("HackerOne could not be reached.")
    status = getattr(response, "status_code", 0)
    if status in (401, 403):
        raise HackerOneCredentialsRejected("HackerOne rejected the API credentials.")
    if status >= 400:
        raise HackerOneUnavailable("HackerOne answered %d for the identity check." % status)
    try:
        payload = response.json()
    except ValueError:
        raise HackerOneUnavailable("HackerOne returned a body that is not JSON.")
    attributes = ((payload.get("data") or {}).get("attributes") or {})
    handle = str(attributes.get("username") or "").strip()
    if not handle:
        raise HackerOneUnavailable("HackerOne answered without a username.")
    return {"username": handle, "name": str(attributes.get("name") or "").strip()}


def fetch_program_scope(
    program: str,
    username: str,
    token: str,
    *,
    timeout: int = TIMEOUT_SECONDS,
    use_cache: bool = True,
) -> ProgramScope:
    """The program's scope, from cache when it is fresh, else from HackerOne.

    Raises HackerOneCredentialsRejected or HackerOneUnavailable. Messages never
    contain the credentials and never contain request detail.
    """
    key = "%s|%s" % (username.strip().lower(), program)
    if use_cache:
        cached = CACHE.get(key)
        if cached is not None:
            return cached
    try:
        import requests
    except ImportError:  # pragma: no cover - requests is a hard dependency
        raise HackerOneUnavailable("The HTTP client is not available on the server.")

    url = API_ROOT + SCOPES_PATH % program
    assets: List[Asset] = []
    excluded: List[Asset] = []
    for page in range(1, MAX_PAGES + 1):
        try:
            response = requests.get(
                url,
                params={"page[number]": page, "page[size]": PAGE_SIZE},
                auth=(username.strip(), token.strip()),
                headers={"Accept": "application/json"},
                timeout=timeout,
            )
        except Exception:  # noqa: BLE001 - the message must carry no request detail
            raise HackerOneUnavailable("HackerOne could not be reached.")
        status = getattr(response, "status_code", 0)
        if status in (401, 403):
            raise HackerOneCredentialsRejected("HackerOne rejected the API credentials.")
        if status == 404:
            raise HackerOneUnavailable(
                "HackerOne has no program with that handle, or the account is not a "
                "member of it."
            )
        if status >= 400:
            raise HackerOneUnavailable("HackerOne answered %d for this program." % status)
        try:
            payload = response.json()
        except ValueError:
            raise HackerOneUnavailable("HackerOne returned a body that is not JSON.")
        page_assets, page_excluded = parse_assets(payload)
        assets.extend(page_assets)
        excluded.extend(page_excluded)
        if not (payload.get("links") or {}).get("next"):
            break
    if not assets:
        raise HackerOneUnavailable(
            "HackerOne returned no host assets this app can scan for that program."
        )
    scope = ProgramScope(
        program=program,
        assets=assets,
        out_of_scope=excluded,
        fetched_at=contract.isoformat(contract.utc_now()),
    )
    if use_cache:
        CACHE.set(key, scope)
    return scope
