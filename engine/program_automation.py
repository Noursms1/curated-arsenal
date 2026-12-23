# -*- coding: utf-8 -*-
"""The automation badge a program row carries, before the program is opened.

Today the automation answer lives on the program card, which means a person finds
out whether a program forbids automated testing only after opening it. This module
turns the card's own parse into a three-state badge the list can show, and it does
nothing else: it reads no policy, fetches nothing, and guesses nothing. A row is
badged only from a brief this deployment has already built.

The rule that outranks the feature: `permitted` is returned only when the policy
text was actually read and the parse found no prohibition. A policy that was never
fetched, could not be read, or says nothing about automation is `not_stated`,
never `permitted`. One false `permitted` sends a run where automation is banned,
which is worse than the problem the badge solves.
"""
from __future__ import annotations

import hashlib
from typing import Any, Dict, Optional

PERMITTED = "permitted"
FORBIDDEN = "forbidden"
NOT_STATED = "not_stated"

BADGES = (PERMITTED, FORBIDDEN, NOT_STATED)

LABELS = {
    PERMITTED: "automation: permitted",
    FORBIDDEN: "automation: forbidden",
    NOT_STATED: "automation: not stated",
}

# The brief's own item states, mapped to the badge. `allowed` and
# `needs_validation` both mean the policy was read and states no prohibition: the
# second adds that the reports need validating, which the card carries and the
# badge does not contradict.
_ITEM_STATE = {
    "forbidden": FORBIDDEN,
    "allowed": PERMITTED,
    "needs_validation": PERMITTED,
}


def badge(brief: Optional[Dict[str, Any]]) -> str:
    """The badge for one program brief, from the parse that brief already carries.

    A brief that is unavailable, unreadable, or built without policy text cannot
    produce `permitted`: the item is either missing or `not_stated`, and both come
    back as `not_stated`.
    """
    if not isinstance(brief, dict):
        return NOT_STATED
    for item in brief.get("items") or ():
        if isinstance(item, dict) and item.get("id") == "automated_scanning":
            return _ITEM_STATE.get(str(item.get("state") or ""), NOT_STATED)
    return NOT_STATED


def policy_text(*, policy=None, in_scope=(), out_of_scope=(), rules=None, faq=()):
    """The one assembly a policy hash is taken over, in a fixed order.

    Two readers of the same program must hash the same bytes, or the hash binds
    nothing and every comparison between them is an explanation instead of a
    check. The order is: the program's prose policy, every in-scope text, every
    out-of-scope text, the rules-of-engagement description, then each FAQ question
    followed by its answer - each part joined with a blank line, UTF-8 with
    replacement, which is what the collection run assembles.

    A part a platform does not publish is omitted rather than replaced with an
    empty line, so the same program assembled twice is the same bytes, and a
    program that gains a FAQ changes its hash.
    """
    parts = []
    if policy:
        parts.append(str(policy))
    parts.extend(str(item) for item in in_scope if item)
    parts.extend(str(item) for item in out_of_scope if item)
    if rules:
        parts.append(str(rules))
    for question, answer in faq:
        if question:
            parts.append(str(question))
        if answer:
            parts.append(str(answer))
    return "\n\n".join(parts)


def policy_hash(text: Optional[str]) -> Optional[str]:
    """The hash a cached badge is valid for, so a changed policy re-reads."""
    if not text:
        return None
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def cache_key(handle: str) -> str:
    return "h1:automation:%s" % (handle or "").strip().lower()


def recall(store: Any, handle: str) -> Optional[Dict[str, Any]]:
    """The cached badge for a program, or None. Never raises for a missing store."""
    if store is None or not handle:
        return None
    try:
        doc = store.load_doc() or {}
    except Exception:  # noqa: BLE001 - a cache that cannot be read is a cache miss
        return None
    entry = (doc.get(cache_key(handle)) or None)
    if not isinstance(entry, dict):
        return None
    if entry.get("badge") not in BADGES:
        return None
    return entry


def remember(store: Any, handle: str, badge_state: str, policy_sha256: Optional[str],
             source: Optional[str] = None) -> bool:
    """Record a badge that was earned by reading the policy. Returns whether it stuck.

    A failed write is a cache miss next time, not an error for the caller: the
    badge is an optimisation over a read that already happened.
    """
    if store is None or not handle or badge_state not in BADGES:
        return False
    try:
        doc = store.load_doc() or {}
        doc[cache_key(handle)] = {
            "badge": badge_state,
            "policy_sha256": policy_sha256,
            "source": source,
        }
        store.save_doc(doc)
        return True
    except Exception:  # noqa: BLE001 - see the docstring
        return False
