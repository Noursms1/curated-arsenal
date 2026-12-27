# -*- coding: utf-8 -*-
"""The programs a hunt runs over: a query over the profiles, not a list.

A count of programs is a fact about a day. "The 65" was true on the day the scope
was read for those 65, and it is not a population: a program that rewrites its
policy, closes its submissions or leaves the account's membership is not one of
them any more, and nothing about that day's count changes when it happens.

So the set is computed, every time, from two current facts:

* the profile, which is a person's reading of that program's policy, with the
  sentences it quotes (engine.program_profiles);
* the platform's record for that program today: whether it is still open and
  still in this account's list.

The rules, and each one is a test:

* A program enters when it has a readable, current profile. Readable means the
  profile carries its fields; current means it was read within
  `program_profiles.FRESH_FOR_HOURS`, or re-read against the policy text this
  run read (see `program_profiles.freshness`).
* A program leaves when its policy withdraws automation: the profile's automation
  state is `forbidden`, which is the same reading the run gate refuses on.
* A program leaves when the platform says it is closed, or when it is no longer
  in the account's list at all.
* A program nobody has profiled is not a member. The generic keyword rules can
  still refuse a run, and they cannot permit one on this population's authority:
  a profile is the thing that says somebody read the policy.

Nothing here is stored. There is no list to edit when a program changes, because
the set is derived from records that change on their own. A caller that wants the
set frozen can record this result, and what it recorded is a query's answer with
the date it was asked, not a membership.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Optional

from . import program_profiles

READER = "hunt_population/1"

# What the platform's record says about a program that is no longer work.
# HackerOne's `state` names how the program is published and its `submission_state`
# says whether reports are taken; a program that takes no reports is not a program
# a hunt can run over, whether it is "disabled" or "paused" for good.
CLOSED_STATES = ("closed", "archived")
CLOSED_SUBMISSION_STATES = ("closed", "disabled")

REASON_NO_PROFILE = "no_profile"
REASON_UNREADABLE = "profile_unreadable"
REASON_EXPIRED = "profile_expired"
REASON_CHANGED = "profile_changed"
REASON_WITHDRAWN = "automation_withdrawn"
REASON_CLOSED = "program_closed"
REASON_NOT_LISTED = "program_not_listed"

REASONS = (REASON_NO_PROFILE, REASON_UNREADABLE, REASON_EXPIRED, REASON_CHANGED,
           REASON_WITHDRAWN, REASON_CLOSED, REASON_NOT_LISTED)


def closed_reason(program: Any) -> Optional[str]:
    """Why the platform's record says this program is closed, or None.

    Only the values that mean closed are read as closed. A value this app does not
    know is not closed: removing a program from a population hides work, and an
    unknown state is not evidence that the work ended.
    """
    if not isinstance(program, dict):
        return None
    state = str(program.get("state") or "").strip().lower()
    submission = str(program.get("submission_state") or "").strip().lower()
    if state in CLOSED_STATES:
        return "the platform reports the program %s" % state
    if submission in CLOSED_SUBMISSION_STATES:
        return "the platform reports submissions %s" % submission
    return None


def _profile_index(profiles: Any) -> Dict[str, Dict[str, Any]]:
    """The profile document, whichever of its two shapes a caller holds."""
    if profiles is None:
        return dict((program_profiles.normalise_handle(handle), profile) for handle, profile
                    in (program_profiles.load_profiles().get("programs") or {}).items())
    if isinstance(profiles, Mapping) and isinstance(profiles.get("programs"), Mapping):
        profiles = profiles.get("programs")
    if not isinstance(profiles, Mapping):
        return {}
    return dict((program_profiles.normalise_handle(handle), profile)
                for handle, profile in profiles.items() if isinstance(profile, dict))


def _program_index(programs: Optional[Iterable[Any]]) -> Dict[str, Dict[str, Any]]:
    index: Dict[str, Dict[str, Any]] = {}
    for program in programs or ():
        if not isinstance(program, dict):
            continue
        handle = program_profiles.normalise_handle(program.get("handle"))
        if handle:
            index[handle] = program
    return index


def members(programs: Optional[Iterable[Any]] = None,
            profiles: Any = None,
            texts: Optional[Mapping[str, str]] = None,
            *,
            now: Any = None) -> Dict[str, Any]:
    """The programs a hunt would run over now, and why each other one is out.

    `programs` is the platform's current list for this account, as
    `engine.hackerone_api.fetch_programs` returns it. `texts` maps a handle to the
    policy text this run read for it, which is what a profile past the freshness
    limit is re-read against; a handle with no text there is not re-read, and an
    old profile of it is out.

    A program the caller lists and nobody has profiled is reported as
    `no_profile` rather than dropped: the population is not the list, and the
    difference between the two is the work nobody has done.
    """
    index = _profile_index(profiles)
    platform = _program_index(programs)
    texts = texts or {}

    rows: List[Dict[str, Any]] = []
    excluded: List[Dict[str, Any]] = []

    def exclude(handle: str, reason: str, note: str) -> None:
        excluded.append({"handle": handle, "reason": reason, "note": note})

    for handle in sorted(set(index) | set(platform)):
        record = platform.get(handle)
        profile = index.get(handle)
        if record is None:
            exclude(handle, REASON_NOT_LISTED,
                    "the program is not in this account's list on the platform")
            continue
        closed = closed_reason(record)
        if closed:
            exclude(handle, REASON_CLOSED, closed)
            continue
        if not profile:
            exclude(handle, REASON_NO_PROFILE,
                    "nobody has read this program's policy into a profile")
            continue
        unreadable = program_profiles.unreadable_reason(profile)
        if unreadable:
            exclude(handle, REASON_UNREADABLE, unreadable)
            continue
        freshness = program_profiles.freshness(profile, texts.get(handle), now=now)
        if not freshness.get("fresh"):
            reason = REASON_CHANGED if freshness.get("state") == program_profiles.FRESHNESS_CHANGED \
                else REASON_EXPIRED
            exclude(handle, reason, freshness.get("note") or "")
            continue
        automation = program_profiles.automation_state(profile)
        if automation == program_profiles.AUTOMATION_FORBIDDEN:
            quote = (program_profiles.field_of(profile, "automation") or {}).get("quote")
            exclude(handle, REASON_WITHDRAWN,
                    "this program's policy forbids automated testing: %s"
                    % (quote or "the profile records a prohibition"))
            continue
        rows.append({
            "handle": handle,
            "name": record.get("name") or profile.get("name"),
            "automation": automation,
            "freshness": freshness.get("state"),
            "read_at": freshness.get("last_read_at"),
            "age_hours": freshness.get("age_hours"),
            # A program whose policy is silent about automation is in the set and
            # each of its steps still needs the person's decision. Saying so here
            # keeps that from reading as a permission.
            "note": (None if automation in (program_profiles.AUTOMATION_ALLOWED,
                                            program_profiles.AUTOMATION_NEEDS_VALIDATION)
                     else "the policy does not settle automated testing, so each step "
                          "needs the user's decision"),
        })

    return {
        "reader": READER,
        "count": len(rows),
        "members": rows,
        "handles": [row["handle"] for row in rows],
        "excluded": excluded,
        "excluded_count": len(excluded),
        "fresh_for_hours": program_profiles.FRESH_FOR_HOURS,
    }
