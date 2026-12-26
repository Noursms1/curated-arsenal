# -*- coding: utf-8 -*-
"""The fabricated records a preview deployment shows, and the one write that puts them there.

A preview of the admin page has to be worth looking at, and it must not be worth attacking:
the page lists callers, issues keys and writes an audit trail, so pointing it at
production's store would both show real people and change what production does. The
separation of the *store* is in ``engine/environment.py`` and ``engine/access.py``; this
module fills the preview's own store with records that are made up.

Two rules, both tested:

* nothing here runs unless the deployment is a preview, so production cannot seed itself
  with fixtures;
* a store that already holds callers is left alone, so a second instance - or the same
  instance after a cold start - does not seed twice.

The records themselves live in ``data/preview/fixtures.json`` rather than in this file, so
what the preview shows can be read and reviewed without running anything. Every name,
address and key in it is invented; no production record was copied into it.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, Optional

from . import access, environment, history, pilot, usage

FIXTURE_PATH = os.path.join("data", "preview", "fixtures.json")


def fixtures(path: Optional[str] = None) -> Dict[str, Any]:
    """The fabricated documents, read from the repository."""
    target = path or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), FIXTURE_PATH)
    with open(target, "r", encoding="utf-8") as handle:
        return json.load(handle)


def ensure_seeded(env: Optional[Dict[str, str]] = None) -> bool:
    """Put the fixtures in this deployment's store, once. True when it wrote something.

    Only a preview writes. A production deployment that somehow called this would find
    itself refused by the first line, and a preview that has already been seeded finds its
    store non-empty and writes nothing.
    """
    if not environment.is_preview(env):
        return False
    try:
        payload = fixtures()
    except (OSError, ValueError):
        return False

    wrote = False
    store = access.state_store_from_env(env=env)
    try:
        current = store.load_doc()
    except access.StateUnavailable:
        # A store that cannot be read is a store to leave alone: the page will say so.
        return False
    if not (isinstance(current, dict) and current.get("callers")):
        store.save_doc(payload["state"])
        wrote = True

    try:
        usage_store = usage.store_from_env()
        if not (usage_store.load_doc() or {}).get("entries"):
            usage_store.save_doc(payload["usage"])
            wrote = True
    except Exception:  # noqa: BLE001 - a preview without a usage record still renders
        pass

    try:
        history_store = history.store_from_env()
        if not (history_store.load_doc() or {}).get("runs"):
            history_store.save_doc(payload["history"])
            wrote = True
    except Exception:  # noqa: BLE001
        pass

    try:
        book = pilot.book_from_env()
        if not pilot.list_requests(book):
            for record in payload.get("pilot") or []:
                book.put(record)
                wrote = True
    except Exception:  # noqa: BLE001
        pass

    return wrote
