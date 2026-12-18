# -*- coding: utf-8 -*-
"""One profile per program: the reading a person made of that program's policy.

config/program_rules.json and config/program_brief.json are keyword rules over
policy text. They are the same rules for every program, so they misread the
programs whose policies are shaped differently: a fixed-payout category, an
"Eligible Issues" section that resolves a grey area in the researcher's favour,
an asset family with its own rules, or thirty ineligible classes under one
heading. A profile is that program read properly, once, with the quote for every
field, and it wins over the generic rules wherever it speaks.

Three things this module will not do:

* Invent a field. A policy that does not state a request rate is recorded as
  "not_stated" with a note saying what the policy does say instead. Every quote
  is checked against the policy text saved in data/policies/<handle>.md, and
  `quote_problems` reports any that are not there.
* Guess a program. A handle that has no profile returns None, and the generic
  rules decide exactly as they did before.
* Decide anything on its own. The profile records what the policy says; the gate
  and the card read it, and the card still says that this app's verdict is the
  app's own.

A profile is stored in config/program_profiles.json under "programs", keyed by
the HackerOne handle. Aliases let the names people use ("amazon" for the
amazonvrp program) resolve to the same profile.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROFILES_FILE = os.path.join(BASE_DIR, "config", "program_profiles.json")

# The states a profile may use for a field. "not_stated" is a fact about the
# policy text, and it is never a permission.
AUTOMATION_ALLOWED = "allowed"
AUTOMATION_NEEDS_VALIDATION = "needs_validation"
AUTOMATION_FORBIDDEN = "forbidden"
AUTOMATION_NOT_STATED = "not_stated"
AUTOMATION_STATES = (
    AUTOMATION_ALLOWED,
    AUTOMATION_NEEDS_VALIDATION,
    AUTOMATION_FORBIDDEN,
    AUTOMATION_NOT_STATED,
)

FIELD_NOT_STATED = "not_stated"

_FIELDS = ("automation", "identification", "request_rate", "testing_window")


_CACHE: Dict[str, Any] = {"mtime": None, "payload": None}


def load_profiles(path: Optional[str] = None) -> Dict[str, Any]:
    """The profile file, with the keys the rest of the module relies on.

    Read once per file change: a card build asks for a profile on every program
    view, and the file is small but the request is not.
    """
    target = path or PROFILES_FILE
    try:
        mtime = os.path.getmtime(target)
    except OSError:
        mtime = None
    if path is None and _CACHE["payload"] is not None and _CACHE["mtime"] == mtime:
        return _CACHE["payload"]
    with open(target, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    programs = payload.get("programs")
    if not isinstance(programs, dict):
        raise ValueError("program_profiles.json must hold an object under 'programs'")
    payload["programs"] = programs
    if path is None:
        _CACHE["mtime"] = mtime
        _CACHE["payload"] = payload
    return payload


def normalise_handle(handle: Optional[str]) -> str:
    return (handle or "").strip().lower()


def get_profile(handle: Optional[str], profiles: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """The profile for a handle or one of its aliases, or None.

    None is the normal answer for a program nobody has profiled yet: the generic
    rules then decide, and nothing pretends a profile exists.
    """
    wanted = normalise_handle(handle)
    if not wanted:
        return None
    programs = (profiles or load_profiles()).get("programs") or {}
    profile = programs.get(wanted)
    if profile is not None:
        return profile
    for key, candidate in programs.items():
        names = {normalise_handle(key), normalise_handle(candidate.get("handle"))}
        names.update(normalise_handle(alias) for alias in candidate.get("aliases") or [])
        if wanted in names:
            return candidate
    return None


def field_of(profile: Optional[Dict[str, Any]], name: str) -> Optional[Dict[str, Any]]:
    """One field of a profile, or None when the profile does not carry it."""
    if not profile:
        return None
    value = profile.get(name)
    if isinstance(value, dict):
        return value
    return None


def is_stated(entry: Optional[Dict[str, Any]]) -> bool:
    """True when a field carries a quote: the policy says it, not just the profile."""
    if not entry:
        return False
    if entry.get("state") == FIELD_NOT_STATED:
        return False
    return bool(entry.get("quote"))


def identification_entries(profile: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The identification field as a list, whichever shape the file uses."""
    if not profile:
        return []
    value = profile.get("identification")
    if isinstance(value, list):
        return [entry for entry in value if isinstance(entry, dict)]
    if isinstance(value, dict):
        return [value]
    return []


def unreadable_reason(profile: Optional[Dict[str, Any]]) -> Optional[str]:
    """Set when the policy could not be fetched: the profile then carries no fields."""
    if not profile:
        return None
    unreadable = profile.get("unreadable")
    if isinstance(unreadable, dict):
        return str(unreadable.get("message") or "The policy could not be read.")
    if isinstance(unreadable, str) and unreadable.strip():
        return unreadable.strip()
    return None


def automation_state(profile: Optional[Dict[str, Any]]) -> Optional[str]:
    entry = field_of(profile, "automation")
    if not entry:
        return None
    state = str(entry.get("state") or "").strip().lower()
    return state if state in AUTOMATION_STATES else None


def automation_verdict(profile: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """What this profile says about running automated tools, for the run gate.

    Returns None when the profile is silent, so the generic rules keep deciding.
    The status vocabulary matches engine.program_rules: "blocked" refuses a run,
    "allowed" lets it start. "needs_validation" allows the run and carries the
    quote that says what unvalidated output is worth, because that is what the
    policy says: running is not forbidden, reporting unverified output is.
    """
    state = automation_state(profile)
    if state is None or state == AUTOMATION_NOT_STATED:
        return None
    entry = field_of(profile, "automation") or {}
    quote = entry.get("quote")
    verdict: Dict[str, Any] = {
        "state": state,
        "status": "blocked" if state == AUTOMATION_FORBIDDEN else "allowed",
        "needs_validation": state == AUTOMATION_NEEDS_VALIDATION,
        "quote": quote,
        "section": entry.get("section"),
        "note": entry.get("note"),
        "source": "profile",
        "handle": profile.get("handle"),
        "program_name": profile.get("name"),
        "rule_id": "profile:automation_%s" % state,
        "reason": "profile:automation_%s" % state,
    }
    if state == AUTOMATION_FORBIDDEN:
        verdict["message"] = (
            "Program rules forbid this: \"%s\" (%s, %s)."
            % (quote, profile.get("name") or profile.get("handle"), entry.get("section") or "policy")
        )
    elif state == AUTOMATION_NEEDS_VALIDATION:
        verdict["message"] = (
            "Running is not forbidden, but this program closes automated findings that were "
            "not validated: \"%s\" (%s)." % (quote, entry.get("section") or "policy")
        )
    else:
        verdict["message"] = None
    return verdict


def snapshot_path(profile: Optional[Dict[str, Any]]) -> Optional[str]:
    """The saved policy text this profile's quotes came from."""
    if not profile:
        return None
    relative = ((profile.get("source") or {}).get("snapshot") or "").strip()
    if not relative:
        return None
    path = os.path.join(BASE_DIR, relative)
    return path if os.path.isfile(path) else None


def read_snapshot(profile: Optional[Dict[str, Any]]) -> Optional[str]:
    path = snapshot_path(profile)
    if path is None:
        return None
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def _flat(text: str) -> str:
    """Whitespace and markdown emphasis normalised, for a quote comparison."""
    return re.sub(r"\s+", " ", text.replace("**", "")).strip().lower()


def quote_problems(profile: Optional[Dict[str, Any]], text: Optional[str] = None) -> List[str]:
    """Quotes in this profile that are not in the policy text it names.

    The point is that a profile cannot drift into a claim the program never
    published: every quote is checked against the saved policy, and a quote that
    is missing is reported rather than shown.
    """
    if not profile:
        return ["no profile"]
    body = text if text is not None else read_snapshot(profile)
    if body is None:
        return ["no saved policy text for %s" % (profile.get("handle") or "?")]
    haystack = _flat(body)
    problems: List[str] = []

    def check(label: str, quote: Optional[str]) -> None:
        if not quote:
            return
        if _flat(quote) not in haystack:
            problems.append("%s: quote not in the saved policy: %r" % (label, quote[:90]))

    for name in ("automation", "request_rate", "testing_window"):
        entry = field_of(profile, name)
        if entry:
            check(name, entry.get("quote"))
            for extra in entry.get("extra_quotes") or []:
                check(name + " (extra)", extra.get("quote"))
    for entry in identification_entries(profile):
        check("identification", entry.get("quote"))
    for entry in profile.get("fixed_payouts") or []:
        check("fixed_payouts", entry.get("quote"))
    for entry in profile.get("eligibility_exceptions") or []:
        check("eligibility_exceptions", entry.get("quote"))
    for entry in profile.get("asset_families") or []:
        check("asset_families", entry.get("quote"))
    for entry in profile.get("cross_asset_rules") or []:
        check("cross_asset_rules", entry.get("quote"))
    for entry in profile.get("ineligible") or []:
        check("ineligible", entry.get("quote"))
    payout = profile.get("payout_model") or {}
    if payout.get("quote"):
        check("payout_model", payout.get("quote"))
    return problems


def describe(profile: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """The card header for a profile: whose policy, read when, from where."""
    if not profile:
        return None
    source = profile.get("source") or {}
    return {
        "handle": profile.get("handle"),
        "name": profile.get("name"),
        "url": source.get("url"),
        "fetched_at": source.get("fetched_at"),
        "retrieved_via": source.get("retrieved_via"),
        "notes": list(profile.get("notes") or []),
    }


def stated_quotes(profile: Optional[Dict[str, Any]]) -> List[str]:
    """Every quote a profile carries, in the order a reader would meet them."""
    if not profile:
        return []
    quotes: List[str] = []

    def add(entry: Optional[Dict[str, Any]]) -> None:
        if not entry:
            return
        if entry.get("quote"):
            quotes.append(str(entry["quote"]))
        for extra in entry.get("extra_quotes") or []:
            if extra.get("quote"):
                quotes.append(str(extra["quote"]))

    for name in ("automation", "request_rate", "testing_window"):
        add(field_of(profile, name))
    for entry in identification_entries(profile):
        add(entry)
    add(profile.get("payout_model"))
    for key in (
        "fixed_payouts",
        "eligibility_exceptions",
        "asset_families",
        "cross_asset_rules",
        "ineligible",
    ):
        for entry in profile.get(key) or []:
            if isinstance(entry, dict):
                add(entry)
    return quotes


def anchor_quote(profile: Optional[Dict[str, Any]]) -> Optional[str]:
    """The quote a live policy has to still contain for the profile to apply.

    The automation line is the field a run turns on, so it is the anchor when the
    profile states one. Otherwise any quote will do: the point is to notice that
    the live text is no longer the text the profile was built from.
    """
    automation = field_of(profile, "automation")
    if is_stated(automation):
        return automation.get("quote")
    quotes = stated_quotes(profile)
    return quotes[0] if quotes else None


def drift(profile: Optional[Dict[str, Any]], live_text: Optional[str]) -> Optional[str]:
    """Why this profile no longer matches the live policy, or None.

    A profile is a reading of a policy as published on a date. If the live text
    has been replaced, the profile's quotes are no longer in it, and applying the
    profile would let an old reading decide a run against a new policy. That is
    the one case where the generic rules take over again, and the card says so.
    """
    if not profile or not live_text or not live_text.strip():
        return None
    anchor = anchor_quote(profile)
    if not anchor:
        return None
    if _flat(anchor) in _flat(live_text):
        return None
    source = profile.get("source") or {}
    return (
        "The live policy no longer contains the sentence this profile was built from "
        "(%s, read on %s). The profile is out of date for this program, so the generic "
        "reading is used until it is refreshed."
        % (source.get("url") or profile.get("handle"), source.get("fetched_at") or "an earlier date")
    )
