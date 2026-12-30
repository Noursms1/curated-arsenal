# -*- coding: utf-8 -*-
"""One eligibility decision, carrying the evidence that produced it.

A decision about whether an automated scan may run is a claim about a policy,
and a claim about a policy is only worth the text it was read from. So a
decision is a record here, not a boolean:

* **Eligibility is evidence.** Each decision carries what the platform itself
  said - the program type, the submission state, the asset and its asset type,
  the automation sentence verbatim - and when each was read. A field the source
  did not answer is `unknown`, and `unknown` closes the decision. An unknown
  never degrades into `allowed`.
* **Silence is not permission.** An automated scan runs only when the policy
  explicitly permits automated testing for that asset type. A policy that is
  silent, or that permits "testing" without saying automated, produces
  `automation_not_stated`, which is a refusal with its reason recorded.
* **A paused program is not scanned.** Submissions paused, closed or disabled
  close the decision until they reopen, whatever the scope lists.

The rules are not new: the run gate (`engine.program_rules`) already refuses on
silence, and the population query (`engine.hunt_population`) already drops a
program whose submissions closed. What is new here is that the decision says
*what it read*, per field, with the source and the time - so a refusal can be
audited and a permission cannot be invented by a missing field.
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Mapping, Optional, Sequence

from . import program_profiles

READER = "scan_eligibility/1"

UNKNOWN = "unknown"
VERIFIED = "verified"

# The fields a decision carries. Every one of them is required: a decision with
# one of these unknown is closed, whatever the others say.
EVIDENCE_FIELDS = ("program_type", "submission_state", "asset", "asset_type",
                   "automation_clause", "verified_at")

SOURCE_PROGRAM = "hackerone:program"
SOURCE_SCOPES = "hackerone:structured_scopes"
SOURCE_POLICY = "hackerone:policy"
SOURCE_PROFILE = "profile"  # a person's reading of SOURCE_POLICY, not the platform

# The platform's values for "not taking reports". `paused` is here on the
# person's instruction: a paused program is not scanned even while its scope is
# listed, until it reopens.
CLOSED_SUBMISSION_STATES = ("closed", "disabled", "paused")
CLOSED_STATES = ("closed", "archived")

# The automation states that permit an automated scan. `needs_validation`
# permits it and says the program closes unvalidated automated findings, which
# is a condition on the run and not a silence.
PERMITTING_STATES = (program_profiles.AUTOMATION_ALLOWED,
                     program_profiles.AUTOMATION_NEEDS_VALIDATION)

REASON_ALLOWED = "allowed"
REASON_NOT_LISTED = "program_not_listed"
REASON_NOT_OPEN = "program_not_open"
REASON_NO_PROFILE = "no_profile"
REASON_UNREADABLE = "profile_unreadable"
REASON_EXPIRED = "profile_expired"
REASON_UNDATED = "profile_undated"
REASON_CHANGED = "profile_changed"
REASON_WITHDRAWN = "automation_withdrawn"
REASON_NOT_STATED = "automation_not_stated"
REASON_UNKNOWN = "evidence_unknown"

REASONS = (REASON_ALLOWED, REASON_NOT_LISTED, REASON_NOT_OPEN, REASON_NO_PROFILE,
           REASON_UNREADABLE, REASON_EXPIRED, REASON_UNDATED, REASON_CHANGED,
           REASON_WITHDRAWN, REASON_NOT_STATED, REASON_UNKNOWN)


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _stamp(value: Any) -> Optional[str]:
    """A verification time as an ISO string, or None when there is none."""
    if value is None:
        return None
    if isinstance(value, datetime):
        moment = value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        return moment.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    text = str(value).strip()
    return text or None


def field(value: Any, source: Optional[str], *, quote: Optional[str] = None,
          state: Optional[str] = None, note: Optional[str] = None,
          read_at: Optional[str] = None) -> Dict[str, Any]:
    """One piece of evidence: what was read, from where, and whether it answered.

    `state` is `verified` only when the source actually said it. An empty value
    is not evidence: a policy that was never read, a record with no such field
    and an asset list with no type are all `unknown`, and `unknown` closes the
    decision rather than reading as an absence of a prohibition.
    """
    if state is None:
        state = UNKNOWN if value in (None, "", [], {}) else VERIFIED
    record: Dict[str, Any] = {
        "value": value if state == VERIFIED else None,
        "state": state,
        "source": source,
    }
    if quote is not None:
        record["quote"] = quote
    if read_at:
        record["read_at"] = read_at
    if note:
        record["note"] = note
    if state != VERIFIED:
        record.setdefault("note", "the source did not answer this field")
    return record


def _program_type(record: Mapping[str, Any], read_at: Optional[str]) -> Dict[str, Any]:
    """Bug bounty or disclosure program, from the platform's own flag.

    HackerOne's `offers_bounties` is the platform's statement of which kind of
    program this is. Without it the type is unknown - a program's name does not
    say it, and guessing would put a VDP's scope under a bounty program's rules.
    """
    offers = record.get("offers_bounties")
    if isinstance(offers, bool):
        return field("bug_bounty" if offers else "vdp", SOURCE_PROGRAM,
                     quote="offers_bounties=%s" % ("true" if offers else "false"),
                     read_at=read_at)
    return field(None, SOURCE_PROGRAM, read_at=read_at,
                 note="the program record carries no offers_bounties flag")


def _submission_state(record: Mapping[str, Any], read_at: Optional[str]) -> Dict[str, Any]:
    state = record.get("submission_state")
    if isinstance(state, str) and state.strip():
        return field(state.strip().lower(), SOURCE_PROGRAM, read_at=read_at)
    return field(None, SOURCE_PROGRAM, read_at=read_at,
                 note="the program record carries no submission_state")


def _asset_evidence(assets: Optional[Sequence[Any]], read_at: Optional[str]):
    """The assets a scan would touch, and their types.

    The type is the platform's `asset_type` for that scope entry. One entry
    without a type makes the whole field unknown: the automation clause can
    permit one asset type and forbid another, so an untyped asset cannot be
    placed under either sentence.
    """
    identifiers: List[str] = []
    types: List[str] = []
    untyped: List[str] = []
    for asset in assets or ():
        if not isinstance(asset, Mapping):
            continue
        identifier = str(asset.get("asset_identifier") or "").strip()
        if not identifier:
            continue
        identifiers.append(identifier)
        kind = str(asset.get("asset_type") or "").strip()
        if kind:
            types.append(kind)
        else:
            untyped.append(identifier)
    if not identifiers:
        return (field(None, SOURCE_SCOPES, read_at=read_at, note="no scope entry was read"),
                field(None, SOURCE_SCOPES, read_at=read_at, note="no scope entry was read"))
    asset_field = field(sorted(identifiers), SOURCE_SCOPES, read_at=read_at)
    if untyped:
        type_field = field(None, SOURCE_SCOPES, read_at=read_at,
                           note="no asset_type for: %s" % ", ".join(sorted(untyped)))
    else:
        type_field = field(sorted(set(types)), SOURCE_SCOPES, read_at=read_at)
    return asset_field, type_field


def _automation_clause(profile: Optional[Mapping[str, Any]],
                       read_at: Optional[str]) -> Dict[str, Any]:
    """The automation sentence, verbatim, with the state the reader recorded.

    `program_profiles.automation_state` applies the section rule and the
    subject rule: a permission cannot be read out of a heading that means
    forbidden, or out of a sentence about manual testing. A profile with no
    automation field at all is unknown - nobody read the policy for it - and a
    profile that recorded silence is `not_stated`, which refuses.
    """
    if not profile:
        return field(None, SOURCE_POLICY, read_at=read_at,
                     note="no profile was read for this program")
    entry = program_profiles.field_of(profile, "automation") or {}
    state = program_profiles.automation_state(profile)
    quote = entry.get("quote")
    section = program_profiles.automation_section(profile)
    policy_read = profile.get("policy_read") or {}
    clause_read_at = _stamp(policy_read.get("at")) or read_at
    if state is None:
        return field(None, SOURCE_PROFILE, read_at=clause_read_at,
                     note="the profile records no automation field")
    record = field(state, SOURCE_PROFILE, quote=quote, read_at=clause_read_at)
    if section:
        record["section"] = section
    if policy_read.get("sha256"):
        record["policy_sha256"] = policy_read.get("sha256")
    if entry.get("note"):
        record["note"] = entry.get("note")
    return record


def decision(handle: str,
             record: Optional[Mapping[str, Any]] = None,
             profile: Optional[Mapping[str, Any]] = None,
             assets: Optional[Sequence[Any]] = None,
             *,
             texts: Optional[Mapping[str, str]] = None,
             now: Any = None,
             verified_at: Any = None) -> Dict[str, Any]:
    """Whether an automated scan of this program's assets may run, and on what.

    `record` is the platform's program record (`state`, `submission_state`,
    `offers_bounties`); `assets` is its structured scope as read this run;
    `profile` is the person's reading of the policy. `verified_at` is when the
    platform read happened; when it is absent the decision has no verification
    time and is closed, because evidence without a date cannot be audited and a
    profile without a date is exactly what the freshness gate refuses.

    A refusal names the first reason that applies and still records every field:
    a paused program with a silent policy says both.
    """
    read_at = _stamp(verified_at) or _now() if verified_at else None
    evidence: Dict[str, Any] = {}
    reason: Optional[str] = None
    note = ""

    if record is None:
        reason = REASON_NOT_LISTED
        note = "the program is not in this account's list on the platform"
        evidence["program_type"] = field(None, SOURCE_PROGRAM, note="no program record was read")
        evidence["submission_state"] = field(None, SOURCE_PROGRAM, note="no program record was read")
    else:
        evidence["program_type"] = _program_type(record, read_at)
        evidence["submission_state"] = _submission_state(record, read_at)

    asset_field, type_field = _asset_evidence(assets, read_at)
    evidence["asset"] = asset_field
    evidence["asset_type"] = type_field
    evidence["automation_clause"] = _automation_clause(profile, read_at)
    evidence["verified_at"] = field(read_at, "this read" if read_at else None,
                                    note=None if read_at else
                                    "the caller passed no verification time")

    if reason is None and record is not None:
        state = str(record.get("state") or "").strip().lower()
        submission = str(evidence["submission_state"].get("value") or "")
        if state in CLOSED_STATES:
            reason = REASON_NOT_OPEN
            note = "the platform reports the program %s" % state
        elif submission in CLOSED_SUBMISSION_STATES:
            reason = REASON_NOT_OPEN
            note = "the platform reports submissions %s" % submission

    if reason is None and not profile:
        reason = REASON_NO_PROFILE
        note = "nobody has read this program's policy into a profile"

    if reason is None:
        unreadable = program_profiles.unreadable_reason(profile)
        if unreadable:
            reason = REASON_UNREADABLE
            note = unreadable

    freshness: Dict[str, Any] = {}
    if reason is None:
        freshness = program_profiles.freshness(profile, (texts or {}).get(handle), now=now)
        if not freshness.get("fresh"):
            state = freshness.get("state")
            reason = {program_profiles.FRESHNESS_CHANGED: REASON_CHANGED,
                      program_profiles.FRESHNESS_UNDATED: REASON_UNDATED}.get(state, REASON_EXPIRED)
            note = freshness.get("note") or ""

    automation = evidence["automation_clause"].get("value")
    if reason is None:
        if automation == program_profiles.AUTOMATION_FORBIDDEN:
            reason = REASON_WITHDRAWN
            note = ("this program's policy forbids automated testing: %s"
                    % (evidence["automation_clause"].get("quote") or "the profile records a prohibition"))
        elif automation not in PERMITTING_STATES:
            reason = REASON_NOT_STATED
            note = ("the policy does not explicitly permit automated testing for this asset type: %s"
                    % (evidence["automation_clause"].get("quote")
                       or "the policy was not read for automation"))

    unknown = [name for name in EVIDENCE_FIELDS if evidence.get(name, {}).get("state") != VERIFIED]
    if reason is None and unknown:
        reason = REASON_UNKNOWN
        note = "no evidence for: %s" % ", ".join(unknown)

    verdict = "allowed" if reason is None else "blocked"
    return {
        "reader": READER,
        "handle": handle,
        "verdict": verdict,
        "reason": REASON_ALLOWED if verdict == "allowed" else reason,
        "note": note,
        "unknown": unknown,
        "evidence": evidence,
        "freshness": freshness.get("state"),
        "automation": automation,
    }
