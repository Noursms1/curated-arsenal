# -*- coding: utf-8 -*-
"""Optional: pull a program's structured scope from the HackerOne API.

Used only when an API token is configured. The token is read from the
environment (or a secret file outside the repository) at run time. It is
never accepted in a request body, never written into the repository, and
never logged: this module does not log requests, headers or responses.

Credentials, in order of precedence:

    HACKERONE_API_USERNAME + HACKERONE_API_TOKEN   (token identifier + value)
    HACKERONE_API_TOKEN="identifier:value"         (one variable)
    HACKERONE_API_TOKEN_FILE=/path/outside/repo    (file containing either)

One request per program with a small page cap. This is a scope lookup, not a
crawler: nothing here walks the program directory or retries in a loop.
"""
from __future__ import annotations

import base64
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

from .scope import normalise_host

API_ROOT = "https://api.hackerone.com/v1"
SCOPES_PATH = "/hackers/programs/%s/structured_scopes"
USERNAME_ENV = "HACKERONE_API_USERNAME"
TOKEN_ENV = "HACKERONE_API_TOKEN"
TOKEN_FILE_ENV = "HACKERONE_API_TOKEN_FILE"
MAX_PAGES = 3
PAGE_SIZE = 100
TIMEOUT_SECONDS = 20

# HackerOne asset types that name a host we can check a target against.
HOST_ASSET_TYPES = {
    "URL": "exact",
    "DOMAIN": "exact",
    "WILDCARD": "wildcard",
    "IP_ADDRESS": "cidr",
}
# Types that are in scope on the program page but are not network targets.
NON_HOST_ASSET_TYPES = {
    "SOURCE_CODE",
    "HARDWARE",
    "OTHER",
    "DOWNLOADABLE_EXECUTABLES",
    "SMART_CONTRACT",
    "MOBILE",
    "EXECUTABLE",
    "AI_MODEL",
}


class HackerOneError(Exception):
    """A scope lookup that did not produce a usable scope."""


class HackerOneNotConfigured(HackerOneError):
    """No API token is configured, so automatic scope pulls are off."""


def _repo_root() -> str:
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def credentials_from_env() -> Optional[Tuple[str, str]]:
    """(identifier, token) or None. Never raises, never logs."""
    token = os.environ.get(TOKEN_ENV, "").strip()
    username = os.environ.get(USERNAME_ENV, "").strip()
    if not token:
        token_file = os.environ.get(TOKEN_FILE_ENV, "").strip()
        if not token_file:
            return None
        # A token file inside the repository is refused: secrets do not live
        # in the tree that gets committed and deployed.
        resolved = os.path.realpath(token_file)
        if os.path.commonpath([resolved, _repo_root()]) == _repo_root():
            raise HackerOneError(
                "The token file is inside the repository. Point it at a path outside the tree."
            )
        try:
            with open(resolved, "r", encoding="utf-8") as handle:
                token = handle.read().strip()
        except OSError:
            raise HackerOneError("The token file could not be read.")
    if ":" in token and not username:
        username, token = token.split(":", 1)
    if not username or not token:
        raise HackerOneError(
            "HackerOne credentials are incomplete: set %s and %s in the deployment "
            "environment." % (USERNAME_ENV, TOKEN_ENV)
        )
    return username, token


def token_configured() -> bool:
    try:
        return credentials_from_env() is not None
    except HackerOneError:
        return False


def _asset_entries(payload: Dict[str, Any]) -> List[Dict[str, str]]:
    """Turn structured_scopes entries into exact/wildcard/cidr scope entries."""
    entries: List[Dict[str, str]] = []
    for item in payload.get("data", []) or []:
        attributes = item.get("attributes", {}) or {}
        if attributes.get("eligible_for_submission") is False:
            continue
        raw_type = str(attributes.get("asset_type") or "").upper()
        identifier = str(attributes.get("asset_identifier") or "").strip()
        if not identifier or raw_type not in HOST_ASSET_TYPES:
            continue
        kind = HOST_ASSET_TYPES[raw_type]
        if kind == "wildcard":
            entries.append({"type": "wildcard", "value": identifier.lstrip("*.")})
            continue
        if kind == "cidr":
            entries.append(
                {"type": "cidr", "value": identifier}
                if "/" in identifier
                else {"type": "exact", "value": identifier}
            )
            continue
        # URL or DOMAIN: keep the host only.
        value = identifier
        if "://" in value:
            host = urlsplit(value).hostname or ""
        else:
            host = value.split("/")[0]
        if not host:
            continue
        try:
            entries.append({"type": "exact", "value": normalise_host(host)})
        except Exception:  # noqa: BLE001 - skip an entry we cannot parse
            continue
    # De-duplicate, keep order.
    seen = set()
    unique = []
    for entry in entries:
        key = (entry["type"], entry["value"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(entry)
    return unique


def fetch_scope(program: str, timeout: int = TIMEOUT_SECONDS) -> Dict[str, Any]:
    """One program's in-scope assets, ready for EngagementStore.save().

    Raises HackerOneNotConfigured when no token is set, HackerOneError when
    the lookup fails. Error messages never contain the token.
    """
    credentials = credentials_from_env()
    if credentials is None:
        raise HackerOneNotConfigured(
            "Automatic scope pulls are off: no HackerOne API token is configured. "
            "Set HACKERONE_API_USERNAME and HACKERONE_API_TOKEN in the deployment "
            "environment (Production and Preview), then redeploy. Alternatively "
            "store the program scope by hand with POST /api/engagements."
        )
    try:
        import requests
    except ImportError:  # pragma: no cover - requests is a hard dependency
        raise HackerOneError("The requests package is not installed on the server.")

    entries: List[Dict[str, str]] = []
    url = API_ROOT + SCOPES_PATH % program
    for page in range(1, MAX_PAGES + 1):
        try:
            response = requests.get(
                url,
                params={"page[number]": page, "page[size]": PAGE_SIZE},
                auth=credentials,
                headers={"Accept": "application/json"},
                timeout=timeout,
            )
        except Exception:  # noqa: BLE001 - message must not carry request detail
            raise HackerOneError("The HackerOne API could not be reached.")
        if response.status_code in (401, 403):
            raise HackerOneError("The HackerOne API rejected the configured credentials.")
        if response.status_code == 404:
            raise HackerOneError("HackerOne has no program with that handle.")
        if response.status_code >= 400:
            raise HackerOneError(
                "The HackerOne API answered %d for this program." % response.status_code
            )
        try:
            payload = response.json()
        except ValueError:
            raise HackerOneError("The HackerOne API returned a body that is not JSON.")
        entries.extend(_asset_entries(payload))
        if not (payload.get("links") or {}).get("next"):
            break
    if not entries:
        raise HackerOneError(
            "The HackerOne scope lists no host assets this app can scan. "
            "Store the scope manually if that is unexpected."
        )
    return {
        "program": program,
        "program_name": program,
        "program_url": "https://hackerone.com/%s" % program,
        "source": "hackerone_api",
        "assets": entries,
        "out_of_scope": [],
    }
