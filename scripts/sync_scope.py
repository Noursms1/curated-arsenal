#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Write a program's scope file from the HackerOne API, to commit by hand.

Run this on your machine, not on the server. The deployment never talks to
HackerOne and needs no token: program scopes are public information, so the
file it produces is committed and read from there.

    export HACKERONE_API_USERNAME=<HackerOne username, or organization token identifier>
    export HACKERONE_API_TOKEN=<token value>
    python scripts/sync_scope.py example-program
    git add data/engagements/example-program.json && git commit

The token is read from the environment at run time. It is never written to the
repository, never printed, and never logged. One request per program, capped at
three pages: this is a scope lookup, not a crawler.

The resulting file is ordinary scope JSON: exact hosts, wildcards and CIDRs.
Anything HackerOne lists that is not a host (source code, hardware, mobile
apps, smart contracts) is skipped, because this app can only scan hosts.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from urllib.parse import urlsplit

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE_DIR)

from engine import contract  # noqa: E402
from engine.engagements import EngagementStore, normalise_program  # noqa: E402
from engine.scope import normalise_host  # noqa: E402

API_ROOT = "https://api.hackerone.com/v1"
SCOPES_PATH = "/hackers/programs/%s/structured_scopes"
USERNAME_ENV = "HACKERONE_API_USERNAME"
TOKEN_ENV = "HACKERONE_API_TOKEN"
MAX_PAGES = 3
PAGE_SIZE = 100
TIMEOUT_SECONDS = 20

HOST_ASSET_TYPES = {
    "URL": "exact",
    "DOMAIN": "exact",
    "WILDCARD": "wildcard",
    "IP_ADDRESS": "cidr",
}


class SyncError(Exception):
    """A lookup that did not produce a usable scope."""


def credentials():
    """(identifier, token) from the environment, or raise SyncError."""
    username = os.environ.get(USERNAME_ENV, "").strip()
    token = os.environ.get(TOKEN_ENV, "").strip()
    if ":" in token and not username:
        username, token = token.split(":", 1)
    if not username or not token:
        raise SyncError(
            "Set %s and %s in your shell before running this. They are read at "
            "run time and never stored." % (USERNAME_ENV, TOKEN_ENV)
        )
    return username, token


def asset_entries(payload):
    """Turn structured_scopes entries into scope entries for the engagement file."""
    entries = []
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
        value = identifier
        host = (urlsplit(value).hostname or "") if "://" in value else value.split("/")[0]
        if not host:
            continue
        try:
            entries.append({"type": "exact", "value": normalise_host(host)})
        except Exception:  # noqa: BLE001 - skip an entry we cannot parse
            continue
    seen = set()
    unique = []
    for entry in entries:
        key = (entry["type"], entry["value"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(entry)
    return unique


def fetch(program, timeout=TIMEOUT_SECONDS):
    import requests

    username, token = credentials()
    entries = []
    url = API_ROOT + SCOPES_PATH % program
    for page in range(1, MAX_PAGES + 1):
        try:
            response = requests.get(
                url,
                params={"page[number]": page, "page[size]": PAGE_SIZE},
                auth=(username, token),
                headers={"Accept": "application/json"},
                timeout=timeout,
            )
        except Exception:  # noqa: BLE001 - message must carry no request detail
            raise SyncError("The HackerOne API could not be reached.")
        if response.status_code in (401, 403):
            raise SyncError("The HackerOne API rejected the configured credentials.")
        if response.status_code == 404:
            raise SyncError("HackerOne has no program with that handle.")
        if response.status_code >= 400:
            raise SyncError("The HackerOne API answered %d." % response.status_code)
        try:
            payload = response.json()
        except ValueError:
            raise SyncError("The HackerOne API returned a body that is not JSON.")
        entries.extend(asset_entries(payload))
        if not (payload.get("links") or {}).get("next"):
            break
    if not entries:
        raise SyncError(
            "That program's scope lists no host assets this app can scan. "
            "Write the file by hand if that is unexpected."
        )
    return entries


def main():
    parser = argparse.ArgumentParser(description="Write a program scope file.")
    parser.add_argument("program", help="HackerOne program handle or URL")
    parser.add_argument("--out-dir", default=None, help="default data/engagements")
    parser.add_argument("--dry-run", action="store_true", help="print, do not write")
    args = parser.parse_args()

    handle = normalise_program(args.program)
    try:
        entries = fetch(handle)
    except SyncError as error:
        print("error: %s" % error, file=sys.stderr)
        return 1

    record = {
        "program": handle,
        "program_name": handle,
        "program_url": "https://hackerone.com/%s" % handle,
        "source": "hackerone_api",
        "stored_at": contract.isoformat(contract.utc_now()),
        "rate_limit_per_minute": 6,
        "assets": entries,
        "out_of_scope": [],
    }
    if args.dry_run:
        print(json.dumps(record, indent=2, ensure_ascii=False))
        return 0

    store = EngagementStore(args.out_dir, base_dir=BASE_DIR)
    from engine.engagements import Engagement

    store.save(Engagement.from_record(record))
    path = store.path_for(handle)
    print("wrote %s with %d in-scope entries" % (os.path.relpath(path, BASE_DIR), len(entries)))
    print("review it, then commit it: git add %s" % os.path.relpath(path, BASE_DIR))
    return 0


if __name__ == "__main__":
    sys.exit(main())
