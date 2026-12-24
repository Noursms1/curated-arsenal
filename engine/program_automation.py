# -*- coding: utf-8 -*-
"""The automation badge a program row carries, before the program is opened.

Today the automation answer lives on the program card, which means a person finds
out whether a program forbids automated testing only after opening it. This module
turns the card's own parse into a badge the list can show, and it does
nothing else: it reads no policy, fetches nothing, and guesses nothing. A row is
badged only from a brief this deployment has already built.

The rule that outranks the feature: `permitted` is returned only when the policy
text was actually read and the parse found no prohibition. A policy that was never
fetched, could not be read, or says nothing about automation is never
`permitted`: it is `not_read`, `read_failed` or `not_stated`, which are three
different claims and are kept apart. One false `permitted` sends a run where automation is banned,
which is worse than the problem the badge solves.
"""
from __future__ import annotations

import hashlib
import time
from typing import Any, Dict, Optional

from . import access

PERMITTED = "permitted"
FORBIDDEN = "forbidden"
NOT_STATED = "not_stated"
# Three ways of not knowing, kept apart because they are different claims.
# `not_stated` says the policy was read and is silent; it is a measurement. The
# other three say why there is no measurement: the platform publishes no such
# field, the field exists but has not been read at the current hash, or the read
# was attempted and failed.
NOT_PUBLISHED = "not_published"
NOT_READ = "not_read"
READ_FAILED = "read_failed"

BADGES = (PERMITTED, FORBIDDEN, NOT_STATED, NOT_PUBLISHED, NOT_READ, READ_FAILED)

# Where the text behind a badge came from. The list response carries every
# program's policy, so a badge can be earned without opening anything; opening a
# program reads the same text again and adds the scope it was checked against.
# The two are recorded apart because they are two readings of one program, and an
# entry that does not say which one it is makes them indistinguishable later.
SOURCE_PROGRAM_LIST = "program_list"
SOURCE_PROGRAM_SCOPE = "program_scope"
SOURCES = (SOURCE_PROGRAM_LIST, SOURCE_PROGRAM_SCOPE)

# Entries written before the source was recorded say "live", and every one of them
# came from opening a program: they rank as a scope read, not as a list read.
LEGACY_SCOPE_SOURCE = "live"

_RANK = {SOURCE_PROGRAM_LIST: 1, SOURCE_PROGRAM_SCOPE: 2}

LABELS = {
    PERMITTED: "automation: permitted",
    FORBIDDEN: "automation: forbidden",
    NOT_STATED: "automation: not stated",
    NOT_PUBLISHED: "automation: not published by this platform",
    NOT_READ: "automation: not read yet",
    READ_FAILED: "automation: the read failed",
}

# The brief's own reasons for being unavailable, mapped to why the badge has no
# measurement. `no_policy_text` is the platform publishing no policy; the other two
# are a read that was attempted and did not produce text.
_UNAVAILABLE_REASON = {
    "no_policy_text": NOT_PUBLISHED,
    "policy_unavailable": READ_FAILED,
    "profile_unreadable": READ_FAILED,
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
    produce `permitted`, and it does not produce `not_stated` either: `not_stated`
    is the claim that the policy was read and is silent, which is a measurement.
    No brief at all is `not_read`; a platform that publishes no policy is
    `not_published`; a read that failed is `read_failed`.
    """
    if not isinstance(brief, dict):
        return NOT_READ
    if str(brief.get("status") or "") == "unavailable":
        return _UNAVAILABLE_REASON.get(str(brief.get("reason") or ""), READ_FAILED)
    for item in brief.get("items") or ():
        if isinstance(item, dict) and item.get("id") == "automated_scanning":
            return _ITEM_STATE.get(str(item.get("state") or ""), NOT_STATED)
    return NOT_READ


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


def store_from_env():
    """The badge cache, under a key of its own.

    It used to share the access layer's document, which meant a badge written into
    a store that held no access state yet created a document with no version and no
    callers - and the access layer then read it as its own. A cache must not be able
    to write into the document that decides who may run anything.
    """
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(base.url, base.token, "%s:automation" % base.prefix)
    return access.FileStateStore(base.path + ".automation.json")


def entry_source(entry: Optional[Dict[str, Any]]) -> Optional[str]:
    """Which read earned an entry, with the older "live" entries read as scope reads."""
    if not isinstance(entry, dict):
        return None
    source = str(entry.get("source") or "")
    if source in SOURCES:
        return source
    if source in ("", LEGACY_SCOPE_SOURCE):
        return SOURCE_PROGRAM_SCOPE
    return None


def remember(store: Any, handle: str, badge_state: str, *, source: str,
             policy_text_sha256: Optional[str] = None,
             scope_text_sha256: Optional[str] = None) -> bool:
    """Record a badge that was earned by reading, and which read earned it.

    ``source`` is required: a badge that does not say whether it came from the list
    response or from opening the program cannot be told apart from the other later,
    and the two are not the same claim.

    Two hashes, because two different things were read. ``policy_text_sha256`` is the
    policy prose itself, which both reads have; ``scope_text_sha256`` is the assembly
    of policy, in-scope and out-of-scope text, which only opening a program has. A
    list read leaves the second one None rather than filling it with the first: a hash
    that claims to cover text nobody read is worse than no hash at all.

    A weaker reading never replaces a stronger one. If a program was opened and its
    badge stored against its scope, a later list load - which read the policy but not
    the scope - keeps the stored entry and its hashes and returns False. A failed
    write is a cache miss next time, not an error for the caller: the badge is an
    optimisation over a read that already happened.
    """
    doc = load_entries(store)
    if not remember_in(doc, handle, badge_state, source=source,
                       policy_text_sha256=policy_text_sha256,
                       scope_text_sha256=scope_text_sha256):
        return False
    return save_entries(store, doc)


def load_entries(store: Any) -> Dict[str, Any]:
    """Every stored entry, read once, for a caller that badges many programs at once.

    The list badges every program it carries, so reading the store per row would be
    hundreds of reads of one document. A store that cannot be read is an empty cache,
    not an error for the caller.
    """
    if store is None:
        return {}
    try:
        doc = store.load_doc() or {}
    except Exception:  # noqa: BLE001 - a cache that cannot be read is a cache miss
        return {}
    return doc if isinstance(doc, dict) else {}


def save_entries(store: Any, doc: Dict[str, Any]) -> bool:
    """Write the document back once, after every row has been applied to it."""
    if store is None or not isinstance(doc, dict):
        return False
    try:
        store.save_doc(doc)
        return True
    except Exception:  # noqa: BLE001 - see remember's docstring
        return False


def remember_in(doc: Dict[str, Any], handle: str, badge_state: str, *, source: str,
                policy_text_sha256: Optional[str] = None,
                scope_text_sha256: Optional[str] = None) -> bool:
    """Apply one entry to a document already in memory, under the same precedence rule.

    This is the rule itself; ``remember`` is this plus a read and a write, for the one
    program a card reads, and the list badges many programs through this and writes
    once.
    """
    if not isinstance(doc, dict) or not handle or badge_state not in BADGES \
            or source not in SOURCES:
        return False
    key = cache_key(handle)
    existing = doc.get(key)
    if isinstance(existing, dict) and existing.get("badge") in BADGES:
        held = entry_source(existing)
        if held is not None and _RANK[held] > _RANK[source]:
            return False
    doc[key] = {
        "badge": badge_state,
        "source": source,
        "policy_text_sha256": policy_text_sha256,
        "scope_text_sha256": scope_text_sha256,
        "read_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    return True
