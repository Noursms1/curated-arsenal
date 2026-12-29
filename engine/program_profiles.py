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

import datetime
import json
import os
import re
from typing import Any, Dict, List, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROFILES_FILE = os.path.join(BASE_DIR, "config", "program_profiles.json")
# A program can ask for an identification header before anybody has read its
# policy into a profile. That is a smaller fact than a profile - a header name
# and the value to send - and it lives in its own file rather than as a profile
# with empty fields, because a profile claims a policy was read and this claims
# nothing of the kind. See load_identification.
IDENTIFICATION_FILE = os.path.join(BASE_DIR, "config", "program_identification.json")

# The states a profile may use for a field. "not_stated" is a fact about the
# policy text, and it is never a permission.
AUTOMATION_ALLOWED = "allowed"
AUTOMATION_NEEDS_VALIDATION = "needs_validation"
AUTOMATION_FORBIDDEN = "forbidden"
AUTOMATION_NOT_STATED = "not_stated"
# Weaker than "allowed" on purpose: the snapshot does not forbid it. Absence of a
# prohibition is not a general permission, so the field says what the text does not say.
AUTOMATION_NOT_PROHIBITED = "not_prohibited_in_snapshot"
AUTOMATION_STATES = (
    AUTOMATION_ALLOWED,
    AUTOMATION_NEEDS_VALIDATION,
    AUTOMATION_FORBIDDEN,
    AUTOMATION_NOT_STATED,
    AUTOMATION_NOT_PROHIBITED,
)

FIELD_NOT_STATED = "not_stated"

# A heading that says the conduct under it is forbidden is not a place a
# permission can be read from, whatever the sentence underneath it says. The
# words are matched inside the heading text, lowercased, so "Prohibited",
# "Disqualifiers" and "Non-Qualifying Vulnerabilities (Out of Scope)" all count.
PROHIBITIVE_HEADING_PHRASES = (
    "prohibit",
    "forbid",
    "disqualif",
    "out of scope",
    "out-of-scope",
    "not allowed",
    "not permitted",
    "ineligible",
    "do not",
    "dont",
    "don't",
    "banned",
)

# A section can also declare its own list prohibited in its opening sentence
# rather than in its heading: Slack's Conduct Guidelines does exactly that.
SECTION_FRAMING_PHRASES = (
    "expressly prohibited",
    "is prohibited",
    "are prohibited",
    "result in disqualification",
    "results in disqualification",
    "will be disqualified",
    "not permitted",
    "not allowed",
)

_HEADING = re.compile(r"^#{1,6}\s*(.+?)\s*#*$")

# A sentence can contain the word "allowed" and still permit something else. Slack's
# eligibility section says "Non-automated testing is allowed": the subject is
# non-automated testing, so as an automation permission it says the opposite of
# what it says. Read as a permission, the word is doing the work and the sentence
# is not.
_PERMISSION_PHRASE = re.compile(
    r"\b(allowed|permitted|permissible|welcome|may (?:use|run|conduct|perform)|"
    r"can (?:use|run|conduct|perform))\b",
    re.I,
)
_NON_AUTOMATION_SUBJECT = re.compile(
    r"\b(non[-\s]?automated|not automated|unautomated|manual(?:ly)?)\b", re.I
)
_NEGATED_PERMISSION = re.compile(r"\b(not|never|no longer)\s+$", re.I)

_FIELDS = ("automation", "identification", "request_rate", "testing_window")


_CACHE: Dict[str, Any] = {"mtime": None, "payload": None}
_IDENTIFICATION_CACHE: Dict[str, Any] = {"mtime": None, "payload": None}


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


def load_identification(path: Optional[str] = None) -> Dict[str, Any]:
    """The identification records, keyed by the handle a program is reached under.

    A missing file is not an error: it means no program has an identification
    record, which is the state the refusal was written for. A file that exists
    but does not hold an object under "programs" is an error, because that is a
    record nobody can read rather than no record at all.
    """
    target = path or IDENTIFICATION_FILE
    try:
        mtime = os.path.getmtime(target)
    except OSError:
        return {"programs": {}}
    if path is None and _IDENTIFICATION_CACHE["payload"] is not None and _IDENTIFICATION_CACHE["mtime"] == mtime:
        return _IDENTIFICATION_CACHE["payload"]
    with open(target, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    programs = payload.get("programs")
    if not isinstance(programs, dict):
        raise ValueError("program_identification.json must hold an object under 'programs'")
    payload["programs"] = programs
    if path is None:
        _IDENTIFICATION_CACHE["mtime"] = mtime
        _IDENTIFICATION_CACHE["payload"] = payload
    return payload


def identification_record(program: Optional[str],
                          records: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """The identification record for a handle or one of its aliases, or None.

    None is the normal answer for a program nobody has recorded a header for.
    It is not permission to run: the caller that needs an identification header
    refuses in that case, which is the whole point of the distinction.
    """
    wanted = normalise_handle(program)
    if not wanted:
        return None
    programs = (records or load_identification()).get("programs") or {}
    record = programs.get(wanted)
    if record is not None:
        return record
    for key, candidate in programs.items():
        names = {normalise_handle(key), normalise_handle(candidate.get("handle"))}
        names.update(normalise_handle(alias) for alias in candidate.get("aliases") or [])
        if wanted in names:
            return candidate
    return None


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


# A sentence that is about automation says so. The words are the ones a policy
# uses when it means automated testing; "traffic" and "requests per second" are
# deliberately absent, because a policy can set a rate without ever saying
# whether a tool may run, and that is the silence this field exists to keep.
_ADDRESSES_AUTOMATION = re.compile(r"(?i)automat|scanner|scanning|rate limit|tool")


def _addresses_automation(quote: Optional[str]) -> bool:
    """Whether a quoted sentence says anything about automated testing at all."""
    return bool(quote and _ADDRESSES_AUTOMATION.search(str(quote)))


def permission_attaches_to_automation(quote: Optional[str]) -> Optional[bool]:
    """Whether the permission in a sentence is a permission for automated testing.

    True when a permission phrase in the sentence is about automated testing,
    False when its subject is something else (non-automated, not automated,
    manual testing) or the permission is negated, and None when the sentence
    states no permission at all, which is the case for a prohibition or a report
    requirement.

    This is the check the word "allowed" cannot make on its own. A sentence is
    read for what it says is allowed, not for containing the word.
    """
    if not quote:
        return None
    verdict: Optional[bool] = None
    for match in _PERMISSION_PHRASE.finditer(quote):
        clause_start = max(
            quote.rfind(".", 0, match.start()),
            quote.rfind(";", 0, match.start()),
            quote.rfind(",", 0, match.start()),
        ) + 1
        before = quote[clause_start : match.start()]
        if _NEGATED_PERMISSION.search(before):
            if verdict is None:
                verdict = False
            continue
        if _NON_AUTOMATION_SUBJECT.search(before):
            return False
        verdict = True
    return verdict


def automation_state(profile: Optional[Dict[str, Any]]) -> Optional[str]:
    """The recorded automation state, with the section rule applied.

    A state of "allowed" or "needs_validation" is a permission, and a permission
    cannot be read out of a sentence that sits under a heading meaning
    prohibited, disqualified, forbidden or out of scope. Slack's policy is the
    case that matters: "Scripting or other automation and brute-forcing of
    intended functionality" reads like a description of tooling and is a line in
    the non-qualifying list. The section the sentence sits in decides, so a
    profile that recorded a permission there is read as a prohibition.
    """
    entry = field_of(profile, "automation")
    if not entry:
        return None
    state = str(entry.get("state") or "").strip().lower()
    if state not in AUTOMATION_STATES:
        return None
    if state in (AUTOMATION_ALLOWED, AUTOMATION_NEEDS_VALIDATION):
        # A permission is a permission for something. A sentence that permits
        # non-automated or manual testing does not permit automated testing.
        if permission_attaches_to_automation(entry.get("quote")) is False:
            return AUTOMATION_FORBIDDEN
        # Both the section the profile recorded and the section the sentence is
        # really in: a mislabelled section is a reading error, and neither one
        # may turn a prohibition into a permission.
        body = read_snapshot(profile)
        for section in (entry.get("section"), automation_section(profile)):
            if section_is_prohibitive(body, section):
                return AUTOMATION_FORBIDDEN
    if state == AUTOMATION_ALLOWED and not _addresses_automation(entry.get("quote")):
        # A recorded `allowed` has to stand on a sentence that is about
        # automation. Robinhood and Wolt are the live cases: their automation
        # quote is a request-header instruction, and their own note says the
        # policy "states no prohibition" - which is silence, not permission. A
        # header instruction is a real requirement and it is not an answer to
        # whether a scanner may run, so the state is silence and the gate sends
        # it to a person.
        return AUTOMATION_NOT_STATED
    return state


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
    section = automation_section(profile)
    verdict: Dict[str, Any] = {
        "state": state,
        # `not_prohibited_in_snapshot` is not a permission and it is not a
        # prohibition: its own message says a run needs a decision rather than an
        # assumption. It resolves to "unstated", which the route refuses, instead
        # of to "allowed", which starts the run.
        "status": ("blocked" if state == AUTOMATION_FORBIDDEN
                   else "unstated" if state == AUTOMATION_NOT_PROHIBITED
                   else "allowed"),
        "needs_validation": state in (AUTOMATION_NEEDS_VALIDATION, AUTOMATION_NOT_PROHIBITED),
        "quote": quote,
        "section": section,
        "note": entry.get("note"),
        "source": "profile",
        "handle": profile.get("handle"),
        "program_name": profile.get("name"),
        "rule_id": "profile:automation_%s" % state,
        "reason": "profile:automation_%s" % state,
    }
    if state == AUTOMATION_FORBIDDEN:
        name = profile.get("name") or profile.get("handle")
        sentence = '"%s" (%s, %s).' % (quote, name, section or "policy")
        note = str(entry.get("note") or "").strip()
        verdict["message"] = (note + " " + sentence) if note else ("Program rules forbid this: " + sentence)
        recorded = str(entry.get("state") or "").strip().lower()
        if recorded in (AUTOMATION_ALLOWED, AUTOMATION_NEEDS_VALIDATION):
            verdict["section_rule"] = True
            verdict["recorded_state"] = recorded
    elif state == AUTOMATION_NEEDS_VALIDATION:
        verdict["message"] = (
            "Running is not forbidden, but this program closes automated findings that were "
            "not validated: \"%s\" (%s)." % (quote, section or "policy")
        )
    elif state == AUTOMATION_NOT_PROHIBITED:
        verdict["message"] = (
            "The snapshot does not prohibit automated testing; it does not permit it either. "
            "What it rejects is stated in the quote, and a run needs a decision rather than an "
            "assumption: \"%s\" (%s)." % (quote, section or "policy")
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


def heading_means_prohibition(section: Optional[str]) -> bool:
    """True when a section heading says the conduct under it is not allowed.

    The heading decides before the sentence does. "Scripting or other automation"
    reads like a description of tooling and is a line under "Non-Qualifying
    Vulnerabilities (Out of Scope)"; the same words under "Test Plan" would be a
    different claim. A profile may not record a permission for a sentence that
    sits under a heading like this.
    """
    if not section:
        return False
    text = re.sub(r"\s+", " ", str(section)).strip().lower()
    return any(phrase in text for phrase in PROHIBITIVE_HEADING_PHRASES)


def section_containing(text: Optional[str], quote: Optional[str]) -> Optional[str]:
    """The heading a sentence sits under in the policy text, or None.

    Read from the saved policy rather than from the profile: the section a
    sentence is really in is what gives it its meaning, so a profile cannot
    decide that for itself. A quote that spans lines is found across them.
    """
    if not text or not quote:
        return None
    target = _flat(quote)
    if not target:
        return None
    headings: List[Optional[str]] = []
    pieces: List[str] = []
    heading: Optional[str] = None
    for raw in text.splitlines():
        stripped = raw.strip()
        match = _HEADING.match(stripped)
        if match:
            heading = match.group(1).strip()
            continue
        headings.append(heading)
        pieces.append(_flat(stripped))
    starts: List[int] = []
    joined = ""
    for piece in pieces:
        starts.append(len(joined))
        joined += piece + " "
    index = joined.find(target)
    if index < 0:
        return None
    for position, start in enumerate(starts):
        if start <= index < start + len(pieces[position]) + 1:
            return headings[position]
    return None


def automation_section(profile: Optional[Dict[str, Any]], text: Optional[str] = None) -> Optional[str]:
    """The section the automation sentence is really in.

    The saved policy decides when it can be read; the profile's own label is the
    fallback, for a profile whose policy text is not available.
    """
    entry = field_of(profile, "automation") or {}
    body = text if text is not None else read_snapshot(profile)
    actual = section_containing(body, entry.get("quote")) if body else None
    return actual or entry.get("section")


def _section_body(text: str, section: str) -> str:
    """The text under one heading, up to the next heading."""
    wanted = _flat(section)
    body: List[str] = []
    inside = False
    for raw in text.splitlines():
        stripped = raw.strip()
        match = _HEADING.match(stripped)
        if match:
            if inside:
                break
            inside = _flat(match.group(1)) == wanted
            continue
        if inside:
            body.append(stripped)
    return "\n".join(body)


def section_is_prohibitive(text: Optional[str], section: Optional[str]) -> bool:
    """True when a section forbids the conduct listed under it.

    Two ways a section says so, and both count. The heading itself can mean it
    ("Disqualifiers", "Non-Qualifying Vulnerabilities (Out of Scope)"), or the
    section can open by declaring its list prohibited (Slack's Conduct
    Guidelines: "the following conduct is expressly prohibited and will result in
    disqualification from the Bug Bounty Program"). A sentence under either kind
    of section is not a permission, whatever words it contains.
    """
    if heading_means_prohibition(section):
        return True
    if not text or not section:
        return False
    body = _section_body(text, str(section))
    if not body:
        return False
    intro: List[str] = []
    for line in body.splitlines():
        stripped = line.strip()
        if not stripped:
            if intro:
                break
            continue
        if re.match(r"^([*\u2022-]|\d+[.)])\s", stripped):
            break
        intro.append(stripped)
    opening = _flat(" ".join(intro) if intro else body[:400])
    return any(phrase in opening for phrase in SECTION_FRAMING_PHRASES)


def section_problems(
    profile: Optional[Dict[str, Any]], text: Optional[str] = None
) -> List[str]:
    """Sentences filed under a section that does not mean what the profile says.

    Two mistakes with one cause, the section a sentence sits in being ignored: a
    quote recorded under the wrong heading, and a permission recorded for a
    sentence under a heading that prohibits. The second is never applied, and
    both are reported here so the profile can be corrected.
    """
    if not profile:
        return ["no profile"]
    body = text if text is not None else read_snapshot(profile)
    if body is None:
        return []
    problems: List[str] = []

    def check(label: str, entry: Dict[str, Any], permission: bool = False) -> None:
        quote = entry.get("quote")
        if not quote:
            return
        actual = section_containing(body, quote)
        recorded = entry.get("section")
        if actual and recorded and _flat(actual) != _flat(recorded):
            problems.append(
                "%s: recorded section %r, but the sentence is under %r" % (label, recorded, actual)
            )
        if permission and section_is_prohibitive(body, actual or recorded):
            problems.append(
                "%s: %r is read as a permission, but it sits under %r, which prohibits"
                % (label, str(quote)[:80], actual or recorded)
            )
        if permission and permission_attaches_to_automation(quote) is False:
            problems.append(
                "%s: %r is read as a permission, but the permission is for a different "
                "subject than automated testing" % (label, str(quote)[:80])
            )

    for name in ("automation", "request_rate", "testing_window"):
        entry = field_of(profile, name)
        if not entry:
            continue
        state = str(entry.get("state") or "").strip().lower()
        check(name, entry, permission=state in (AUTOMATION_ALLOWED, AUTOMATION_NEEDS_VALIDATION))
        for extra in entry.get("extra_quotes") or []:
            check(name + " (extra)", extra)
    return problems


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


def stale_permission_note(profile: Optional[Dict[str, Any]], reason: str) -> str:
    """The sentence for a permission that may no longer hold.

    Used when the profile recorded "allowed" and the policy has changed or could
    not be read since. Refusing is the safe direction, so a run needs the caller
    to accept the last reading, and the record says the run stood on that.
    """
    source = (profile or {}).get("source") or {}
    fetched = str(source.get("fetched_at") or "").strip()
    when = " on %s" % fetched if fetched else ""
    opening = (
        "The policy has changed since this profile was read"
        if reason == "changed"
        else "The live policy could not be read"
    )
    return (
        "%s, and the last reading permitted automated testing%s. A run under it "
        "is recorded as attested." % (opening, when)
    )


def drift(profile: Optional[Dict[str, Any]], live_text: Optional[str]) -> Optional[str]:
    """Why this profile no longer matches the live policy, or None.

    A profile is a reading of a policy as published on a date. If the live text
    has been replaced, the profile's quotes are no longer in it. The profile's
    automation posture still stands as the last one read, marked as last-known,
    because falling back to the keyword rules here would let a program rewrite
    one paragraph and silently re-permit the runs it prohibits. A profile that
    recorded a permission stays a permission, which is why the posture travels
    with its date instead of being applied as if it were current.
    """
    if not profile or not live_text or not live_text.strip():
        return None
    source = profile.get("source") or {}
    if str(source.get("retrieved_via") or "") == "intigriti_researcher_api":
        # A field-derived profile is not a reading of prose. Its automation
        # quote is a sentence this app wrote from the program's own numbers, so
        # it can never appear in the rules description, and comparing the two
        # would report every Intigriti program as changed on every request. It
        # was also built from the record fetched in this request, which makes it
        # the current reading rather than a last-known one.
        return None
    anchor = anchor_quote(profile)
    if not anchor:
        return None
    if _flat(anchor) in _flat(live_text):
        return None
    source = profile.get("source") or {}
    return (
        "The live policy no longer contains the sentence this profile was built from "
        "(%s, read on %s). The posture below is the last one read from that policy, "
        "not a reading of the policy as it stands."
        % (source.get("url") or profile.get("handle"), source.get("fetched_at") or "an earlier date")
    )


def last_known_note(profile: Optional[Dict[str, Any]], reason: str) -> str:
    """The line that marks a posture as last-known rather than current.

    Shown on the card and carried in a refusal, so nobody reads an old reading
    as today's policy. The date is the one the policy was read on, which is the
    only date the profile has.
    """
    source = (profile or {}).get("source") or {}
    fetched = str(source.get("fetched_at") or "").strip()
    when = " on %s" % fetched if fetched else ""
    return (
        "%s The posture shown is the last one read%s, not a reading of the policy "
        "as it stands." % (reason.strip(), when)
    )


# A reading has a date, and the date is a fact of its own.
#
# `drift` notices a policy that was replaced: the sentence the profile was built
# from is no longer in the text. It cannot notice a policy that changed somewhere
# else. A program can raise its rate, add an exclusion, or move its testing window
# and keep the automation sentence word for word, and every one of those is a
# profile that is now wrong while `drift` still says nothing changed.
#
# So the age of the reading is checked separately. Past this many hours the
# profile is not a reading of the policy as it stands until the text a run
# actually read still carries every sentence the profile quotes.
FRESH_FOR_HOURS = 24

FRESHNESS_FRESH = "fresh"
FRESHNESS_REREAD = "reread"
FRESHNESS_EXPIRED = "expired"
FRESHNESS_CHANGED = "changed"
FRESHNESS_CONSTRUCTED = "current_by_construction"
FRESHNESS_UNDATED = "undated"
FRESHNESS_STATES = (FRESHNESS_FRESH, FRESHNESS_REREAD, FRESHNESS_EXPIRED,
                    FRESHNESS_CHANGED, FRESHNESS_CONSTRUCTED, FRESHNESS_UNDATED)


def last_read_at(profile: Optional[Dict[str, Any]]) -> Optional[str]:
    """The date the profile says the policy was read, or None.

    Two shapes exist in the file. A profile built from a fetched policy carries
    `source.fetched_at`; grab's was read in a browser and carries
    `source.read_at`. Both are the same fact and both are read here, because a
    profile that says when it was read must not be treated as undated for using
    the other key.
    """
    source = (profile or {}).get("source") or {}
    for key in ("fetched_at", "read_at"):
        value = str(source.get(key) or "").strip()
        if value:
            return value
    return None


def _moment(value: Any) -> Optional[datetime.datetime]:
    """One ISO instant, with the two shapes the file really uses."""
    text = str(value or "").strip()
    if not text:
        return None
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed


def profile_age_hours(profile: Optional[Dict[str, Any]],
                      now: Any = None) -> Optional[float]:
    """How many hours ago this profile's policy was read, or None when undated."""
    read_at = _moment(last_read_at(profile))
    if read_at is None:
        return None
    moment = _moment(now) if now is not None else datetime.datetime.now(datetime.timezone.utc)
    if moment is None:
        moment = datetime.datetime.now(datetime.timezone.utc)
    return (moment - read_at).total_seconds() / 3600.0


def freshness(profile: Optional[Dict[str, Any]], live_text: Optional[str] = None,
              *, now: Any = None, read_at: Any = None) -> Dict[str, Any]:
    """Whether this profile is a reading of the policy as it stands, and why not.

    `live_text` is the policy a run read for itself, not the saved snapshot. The
    saved snapshot is what the profile was built from, so checking the profile
    against it can only ever say the profile matches itself.

    Six states, and each one is a different claim:

    * `fresh` - read within FRESH_FOR_HOURS, so no re-read is owed.
    * `reread` - older than that, and every sentence the profile quotes is in the
      text this run read. The re-read happened and it confirmed the profile.
    * `changed` - older than that, and a quoted sentence is no longer in the text
      this run read. The re-read happened and it found the profile out of date.
    * `expired` - older than that, and no text was read for this run, so there was
      nothing to re-read it against. This is the state that stops a step.
    * `undated` - the profile records no date it was read, so it cannot be aged.
      The age rule cannot fire on a reading with no date, so with no live text it
      keeps the last-known treatment: the caller's consent, recorded. It is not
      the same claim as `expired`, and the note says which one it is.
    * `current_by_construction` - an Intigriti profile, built from the record
      fetched in the same request, so it cannot be older than the request.

    A profile that could not be fetched at all (`unreadable`) is not a reading to
    age; it carries no fields and the gate refuses it on that ground.
    """
    record: Dict[str, Any] = {
        "state": None,
        "fresh": False,
        "age_hours": None,
        "last_read_at": last_read_at(profile),
        "read_at": str(read_at or "").strip() or None,
        "checked": 0,
        "missing": [],
        "reason": None,
        "note": None,
    }
    if not profile:
        record["reason"] = "no_profile"
        return record
    source = profile.get("source") or {}
    if str(source.get("retrieved_via") or "") == "intigriti_researcher_api":
        record["state"] = FRESHNESS_CONSTRUCTED
        record["fresh"] = True
        record["age_hours"] = 0.0
        return record
    age = profile_age_hours(profile, now)
    record["age_hours"] = round(age, 3) if age is not None else None
    if age is None:
        record["state"] = FRESHNESS_UNDATED
        record["reason"] = "no_read_date"
        if (live_text or "").strip():
            # Undated but re-read in this run: the text answers the question the
            # date could not, so the profile is confirmed the same way an old one is.
            missing = quote_problems(profile, live_text)
            record["missing"] = missing
            record["checked"] = len(stated_quotes(profile))
            if not missing:
                record["state"] = FRESHNESS_REREAD
                record["fresh"] = True
                return record
        record["note"] = undated_note(profile)
        return record
    if age <= FRESH_FOR_HOURS:
        record["state"] = FRESHNESS_FRESH
        record["fresh"] = True
        return record
    if not (live_text or "").strip():
        record["state"] = FRESHNESS_EXPIRED
        record["reason"] = "not_reread"
        record["note"] = expired_note(profile)
        return record
    missing = quote_problems(profile, live_text)
    record["missing"] = missing
    record["checked"] = len(stated_quotes(profile))
    if missing:
        record["state"] = FRESHNESS_CHANGED
        record["reason"] = "a_quoted_sentence_is_gone"
        record["note"] = changed_note(profile, missing)
        return record
    record["state"] = FRESHNESS_REREAD
    record["fresh"] = True
    return record


def _read_date(profile: Optional[Dict[str, Any]]) -> str:
    return last_read_at(profile) or "a date the profile does not record"


def expired_note(profile: Optional[Dict[str, Any]]) -> str:
    """The line for a profile too old to stand on and not re-read in this run."""
    return (
        "This profile was read on %s, more than %d hours ago, and the policy was not "
        "re-read for this run. A reading that old is not a reading of the policy as it "
        "stands: the run stops until the policy is read again."
        % (_read_date(profile), FRESH_FOR_HOURS)
    )


def undated_note(profile: Optional[Dict[str, Any]]) -> str:
    """The line for a reading that carries no date it was read."""
    return (
        "This profile records no date its policy was read, and the policy was not "
        "re-read for this run, so nothing here can say the reading is under the "
        "freshness limit. The run stops until the policy is read again."
    )


def changed_note(profile: Optional[Dict[str, Any]], missing: List[str]) -> str:
    """The line for an old profile whose re-read found a sentence it quotes gone."""
    fields = sorted({str(item).split(":", 1)[0] for item in missing or []})
    return (
        "This profile was read on %s, and the policy read for this run no longer "
        "carries %s it quotes (%s). The re-read happened and found the profile out of "
        "date, so it cannot authorize this step until it is read again."
        % (_read_date(profile),
           "a sentence" if len(fields) == 1 else "sentences",
           ", ".join(fields) or "a field")
    )


def stated_rate_per_second(profile: Optional[Dict[str, Any]]) -> Optional[int]:
    """The requests-per-second rate a program published as a number, or None.

    Only a number the program stated as a number is returned. A rate written in
    prose is not parsed here: engine.recon reads prose for its own spacing, and
    the pipeline's rate comes from this field, so a misreading of one sentence
    cannot raise a program's limit. A profile built from Intigriti's rules of
    engagement carries the number; a HackerOne profile quotes the sentence and
    carries no number, which leaves the caller's rate in place exactly as before.
    """
    entry = field_of(profile, "request_rate")
    if not entry:
        return None
    if str(entry.get("state") or "").strip().lower() == FIELD_NOT_STATED:
        return None
    value = entry.get("per_second")
    if isinstance(value, bool):
        return None
    if isinstance(value, int) and value > 0:
        return value
    return None


# A program publishes its requirement as it words it: "X-Bug-Bounty:
# HackerOne-<username>". The handle is the researcher's own and arrives with the
# request, so the profile keeps the placeholder and the run fills it. One
# renderer, whichever platform the profile came from: a placeholder is a
# placeholder.
USERNAME_PLACEHOLDER_RE = re.compile(r"<\s*username\s*>", re.I)

# A program may word the same requirement with braces: "X-Bug-Bounty: {username}".
# The profile keeps whichever the page uses and the renderer fills both, because a
# literal placeholder in a header identifies nobody.
BRACE_USERNAME_PLACEHOLDER_RE = re.compile(r"\{\s*username\s*\}", re.I)

# Anything still shaped like a placeholder once rendering is done is a problem: it
# is either a name this renderer does not fill or one it filled and missed. Silence
# here is what let three profiles ship a literal "{username}" to a gate that said
# allowed.
PLACEHOLDER_SHAPE_RE = re.compile(r"<\s*[A-Za-z_][\w.-]*\s*>|\{\s*[A-Za-z_][\w.-]*\s*\}")

# A handle is user input and a header value is a place user input can inject, so
# it is validated here rather than trusted because a caller validated it
# somewhere else. Letters, digits and the separators a platform actually allows.
HANDLE_SAFE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@+-]{0,63}$")


def render_required_value(value: Any, handle: Optional[str] = None,
                          name: Optional[str] = None) -> Tuple[str, Optional[str]]:
    """Fill the placeholders a profile may write into a header's value.

    Returns the value and a problem, or (value, None). A value that still carries
    a placeholder is a problem rather than a header to send: the program asked to
    be able to identify the traffic, and sending the literal placeholder instead
    is worse than not sending it at all.
    """
    text = str(value if value is not None else "")
    placeholders = (USERNAME_PLACEHOLDER_RE, BRACE_USERNAME_PLACEHOLDER_RE)
    if not any(rx.search(text) for rx in placeholders):
        leftover = PLACEHOLDER_SHAPE_RE.search(text)
        if leftover:
            return text, (
                "the header %r carries the placeholder %r, which this run cannot fill: sending it "
                "would identify nobody" % (name or text, leftover.group(0))
            )
        return text, None
    wanted = str(handle or "").strip()
    if not wanted:
        which = ("the header %r with the value %r" % (name, text)) if name else (
            "the header value %r" % text)
        return text, (
            "the program requires %s, which names your username, and this run "
            "carries none" % which
        )
    if not HANDLE_SAFE_RE.match(wanted):
        return text, (
            "the handle %r cannot go into the header %r: it carries a character a "
            "header value does not allow" % (wanted, name or text)
        )
    rendered = text
    for rx in placeholders:
        rendered = rx.sub(wanted, rendered)
    leftover = PLACEHOLDER_SHAPE_RE.search(rendered)
    if leftover:
        return rendered, (
            "the header %r still carries the placeholder %r after rendering: it would identify "
            "nobody" % (name or rendered, leftover.group(0))
        )
    return rendered, None


def _render_required_block(block: Dict[str, Any], handle: Optional[str]) -> Dict[str, Any]:
    """One required-headers block rendered: the headers to send, and the problems."""
    headers: Dict[str, str] = {}
    problems = [str(item) for item in block.get("problems") or [] if str(item or "").strip()]
    for name, value in (block.get("headers") or {}).items():
        text = str(name or "").strip()
        if not text:
            continue
        rendered, problem = render_required_value(value, handle, name=text)
        if problem:
            # Not in headers: a placeholder sent literally is a header the
            # program did not ask for, and it would look identified.
            problems.append(problem)
            continue
        headers[text] = rendered
    return {"headers": headers, "problems": problems}


# Four answers to one question, and the run record has to say which one it got.
# They are different statements and a reader must not have to infer which: a
# policy that states no requirement is not the same as a policy nobody has read,
# and neither is the same as a requirement that could not be formed.
STATE_POLICY_STATES_NONE = "policy_states_none"
STATE_POLICY_REQUIRES = "policy_requires"
STATE_IDENTIFICATION_RECORDED = "identification_recorded"
STATE_POLICY_NOT_READ = "policy_not_read"
STATE_IDENTIFICATION_UNANSWERED = "policy_read_unanswered"
# Read for this run, from the policy text as it is now, with the snapshot the
# verdict will cite. Kept apart from the profile's `explicitly_none`, which is a
# reading somebody committed rather than one taken at the moment of the run.
STATE_POLICY_READ_SILENT = "policy_read_silent"
# The read was attempted and did not produce a policy: a refusal with a reason,
# never a fallback to what the deployment read earlier.
STATE_POLICY_READ_FAILED = "policy_read_failed"
# The policy was read and it names a header. Different from a read that failed:
# nothing is unknown here, and what is missing is the value, which is a record.
STATE_IDENTIFICATION_NAMED_IN_PROSE = "identification_named_in_prose"
# The profile was read and it carries no required_headers block. That is a reading
# of the policy, not a gap in it: the policy named no header, so the run carries
# none. It is kept apart from `policy_states_none`, which is a committed decision
# that a program requires no header, and from `policy_read_unanswered`, which
# said nobody had answered the question. Naming it lets the run proceed and still
# says which of the two ways it came to send nothing.
STATE_POLICY_NAMED_NONE = "policy_named_none"

IDENTIFICATION_NOT_REQUIRED = (
    "no identification requirement in the program's policy")
IDENTIFICATION_NOT_ESTABLISHED = (
    "identification was not established: this program's policy has not been read, so whether it "
    "asks for a header is unknown")
IDENTIFICATION_NAMED_IN_PROSE = (
    "the program's policy names an identification header and no record carries its value: prose "
    "cannot become a header value, so record it under 'programs' in "
    "config/program_identification.json")
IDENTIFICATION_UNANSWERED = (
    "identification was not established: the program's policy has been read, but the profile does "
    "not answer whether it asks for a header")

# The handle a run sends as identification is the owner's, declared at run start.
# This deployment carries its own copy in the environment, and the two have to be
# the same person before a request goes out: a rendered header is not evidence
# that it names the right researcher. Missing on either side is a refusal, not a
# warning - a warning leaves the run going out under a header nobody chose.
HANDLE_ENV = "ARSENAL_HACKERONE_HANDLE"

HANDLE_DECLARED_MISSING = "handle_declared_missing"
HANDLE_DEPLOYMENT_MISSING = "handle_deployment_missing"
HANDLE_MISMATCH = "handle_mismatch"

HANDLE_MESSAGES = {
    HANDLE_DECLARED_MISSING: (
        "the run declares no handle, so the identification header it would send names nobody"),
    HANDLE_DEPLOYMENT_MISSING: (
        "this deployment carries no %s, so the handle the run would send cannot be compared "
        "with the owner's" % HANDLE_ENV),
    HANDLE_MISMATCH: (
        "the run declares handle %r and this deployment carries %r: two handles are two people, "
        "and the identification header would name the wrong one"),
}


def handle_agreement(declared: Optional[str], deployment: Optional[str]) -> Dict[str, Any]:
    """Whether the handle a run declares is the one this deployment would send.

    `declared` is the owner's declaration at run start; `deployment` is the value
    this process carries in ARSENAL_HACKERONE_HANDLE. Comparison ignores case,
    because a handle is a name rather than a token. Nothing here reads the
    environment itself: the caller passes what it holds, so a test can state both
    sides without a process to set up.
    """
    left = str(declared or "").strip().lower()
    right = str(deployment or "").strip().lower()
    if not left:
        return {"ok": False, "reason": HANDLE_DECLARED_MISSING,
                "message": HANDLE_MESSAGES[HANDLE_DECLARED_MISSING],
                "declared": declared or None, "deployment": deployment or None}
    if not right:
        return {"ok": False, "reason": HANDLE_DEPLOYMENT_MISSING,
                "message": HANDLE_MESSAGES[HANDLE_DEPLOYMENT_MISSING],
                "declared": declared, "deployment": None}
    if left != right:
        return {"ok": False, "reason": HANDLE_MISMATCH,
                "message": HANDLE_MESSAGES[HANDLE_MISMATCH] % (declared, deployment),
                "declared": declared, "deployment": deployment}
    return {"ok": True, "reason": None, "message": None,
            "declared": declared, "deployment": deployment}
IDENTIFICATION_NAMED_NONE = (
    "the program's policy was read and names no identification header, so this run sent none")


def identification_note(block: Optional[Dict[str, Any]]) -> str:
    """The sentence a run record carries about identification, from the block.

    One sentence per state, because the states are not interchangeable: a run
    that says "not established" when the policy was read and asks for nothing is
    claiming an unknown that does not exist, and one that stays silent leaves the
    reader to guess which of the four happened.
    """
    block = block or {}
    state = block.get("state")
    sent = ", ".join(sorted(block.get("headers") or {}))
    if state == STATE_POLICY_STATES_NONE:
        return IDENTIFICATION_NOT_REQUIRED
    if state == STATE_POLICY_REQUIRES:
        return "the program's policy states an identification requirement, and this run sent %s" % sent
    if state == STATE_IDENTIFICATION_RECORDED:
        return ("the program's identification requirement is recorded outside a profile, and this "
                "run sent %s" % sent)
    if state == STATE_POLICY_NOT_READ:
        return IDENTIFICATION_NOT_ESTABLISHED
    if state == STATE_IDENTIFICATION_UNANSWERED:
        return IDENTIFICATION_UNANSWERED
    if state == STATE_POLICY_NAMED_NONE:
        return IDENTIFICATION_NAMED_NONE
    if state == STATE_POLICY_READ_SILENT:
        snapshot = block.get("snapshot") or {}
        digest = str(snapshot.get("sha256") or "")
        return (
            "no identification requirement in the program's policy, read for this run from the "
            "policy text with sha256 %s" % digest)
    if state == STATE_IDENTIFICATION_NAMED_IN_PROSE:
        return IDENTIFICATION_NAMED_IN_PROSE
    if state == STATE_POLICY_READ_FAILED:
        return ("identification was not established: the policy could not be read for this run (%s)"
                % "; ".join(block.get("problems") or []))
    return IDENTIFICATION_NOT_ESTABLISHED


# The refusal is read by whoever hits it, at the moment a run stops, and the two
# places a requirement can be recorded are not guessable from the code. So the
# message names both, with the key each one lives under.
WHERE_THE_REQUIREMENT_GOES = (
    "To record it, add the program under 'programs' in config/program_profiles.json with the "
    "header its policy asks for, or - when nobody has read the policy yet - an identification "
    "record under 'programs' in config/program_identification.json carrying that header."
)


def required_headers(profile: Optional[Dict[str, Any]],
                     handle: Optional[str] = None,
                     program: Optional[str] = None) -> Dict[str, Any]:
    """The headers a program requires on every request, and the ones it cannot have.

    A program can require a user agent and a request header (Intigriti publishes
    both as fields). The profile carries them already rendered; this reads the
    block the same way whichever source built it, so a run does not need to know
    where the requirement came from.

    A program with no profile can still have an identification record: the header
    it asks for, recorded on its own because the policy has not been read. That
    record is read here, and only when there is no profile to read instead - a
    profile is the fuller answer and it wins. `program` is the handle the record
    is keyed by; a caller that does not pass it gets the profile-only behaviour,
    which refuses when there is no profile.

    "problems" is not decoration: a required header that cannot be formed is a
    reason to refuse the run, because testing without the header a program asked
    for is testing the program asked not to receive. "unknown_program" marks the
    one problem that is about the record rather than the header: nothing at all is
    known about this program's identification.

    A profile that was read and carries no block is not that case. It is the
    policy naming no header, which is `policy_named_none`: no problems, no
    headers, and the run proceeds with the record saying which reading produced
    that. Only a program nobody has read - no profile and no record - refuses.
    """
    if not profile:
        record = identification_record(program)
        if record is not None:
            rendered = _render_required_block(record, handle)
            rendered["source"] = "identification_record"
            rendered["state"] = STATE_IDENTIFICATION_RECORDED
            return rendered
        # Not a clean-looking empty: a caller that checks "problems" must see that
        # there was nothing to read, or a run wired to a program with no profile
        # looks guarded and carries no identification at all.
        return {"headers": {}, "problems": [
            "no profile or record exists for this program, and its policy has not been read: the "
            "run would carry no identification header. " + WHERE_THE_REQUIREMENT_GOES],
            "unknown_program": True, "state": STATE_POLICY_NOT_READ}
    block = profile.get("required_headers")
    if not isinstance(block, dict):
        # A profile that was read and carries no block is a reading, not a gap:
        # the policy names no header, so the run carries none and the record says
        # which reading produced that. Refusing here refused every program whose
        # policy asks for an email alias rather than a header - spacexsi,
        # cloudflare and amazonvrp - and a run that cannot start is not safer
        # than one that starts unidentified and says so.
        return {"headers": {}, "problems": [], "state": STATE_POLICY_NAMED_NONE}
    if block.get("explicitly_none") is True:
        # A program that requires no header is a decision, and it is written as one.
        # It must not read the same as a block that was never filled in.
        return {"headers": {}, "problems": [], "state": STATE_POLICY_STATES_NONE}
    rendered = _render_required_block(block, handle)
    rendered["state"] = STATE_POLICY_REQUIRES
    return rendered
