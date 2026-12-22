# -*- coding: utf-8 -*-
"""Turn a Bugcrowd engagement's brief and scope into a program profile.

`engine.program_profiles` holds one profile per program: what that program's
policy says, field by field, with the quote for each. For a HackerOne program a
person reads the policy once and writes the profile by hand. Intigriti publishes
the same facts as fields, so `engine.intigriti_profile` writes the profile itself.
Bugcrowd sits between the two: its scope and its safe harbour are structured, and
its automation rule, rate and required headers are prose in the brief.

So this module does the part that is data, and is honest about the part that is
not:

  * **automation** - a brief that forbids automated tools in words this build
    recognises sets the profile to forbidden, and the sentence it read is the
    quote. A brief that says nothing leaves the platform's own posture, which is
    the conditional one: running is not forbidden, and a report that was not
    validated is rejected. That quote is the code of conduct's, and it is what
    `automation_verdict` reports as needs_validation.
  * **rate** - a number the brief states is a rate; a sentence it does not state
    as a number is not parsed into one. The pipeline's own default stays in place
    and the run records that it is this repository's number, not the program's.
  * **safe harbour** - structured on the brief (`safe_harbor_status`: full,
    partial, or null), so it is read rather than inferred.
  * **identification** - Bugcrowd publishes no structured header requirement, and
    the API exposes no handle, so a brief that names one in prose is a gap the
    card shows. A run does not send a literal placeholder to make it look filled.

Nothing downstream needs to know which source the profile came from: the gate,
the planner and the program card read the same shape they read for every other
program.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from . import bugcrowd_conduct, bugcrowd_report, program_profiles

SECTION_BRIEF = "Program brief"
SECTION_TERMS = "Standard Disclosure Terms"
SECTION_CONDUCT = "Code of Conduct"

def _flat(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def brief_text(brief: Optional[Dict[str, Any]]) -> str:
    brief = brief or {}
    return "\n\n".join(
        part for part in (
            str(brief.get("description") or ""),
            str(brief.get("targets_overview") or ""),
            str(brief.get("additional_information") or ""),
        ) if part
    )


def _sentence_around(text: str, start: int, end: int) -> str:
    left = max(text.rfind(".", 0, start), text.rfind("\n", 0, start)) + 1
    right = text.find(".", end)
    if right == -1:
        right = min(len(text), end + 200)
    return _flat(text[left:right + 1])


def automation_entry(brief: Optional[Dict[str, Any]],
                     config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The automation field, from the brief first and the platform second.

    One reading of the brief, in `bugcrowd_report.brief_rules`, used by the gate
    and by the card alike: two parsers of the same sentence is how a run gets
    refused by one and permitted by the other.
    """
    config = config or bugcrowd_conduct.load()
    rules = bugcrowd_report.brief_rules(brief, config)
    if rules.get("automation_forbidden"):
        return {
            "state": program_profiles.AUTOMATION_FORBIDDEN,
            "quote": rules.get("forbidden_sentence") or ", ".join(rules.get("forbidden_phrases") or []),
            "section": SECTION_BRIEF,
            "note": (
                "The brief forbids automated tools in its own words, and Bugcrowd's terms say the "
                "program brief supersedes them. This is the brief's rule, not a reading of the "
                "platform's."
            ),
        }
    return {
        "state": program_profiles.AUTOMATION_NEEDS_VALIDATION,
        "quote": bugcrowd_conduct.quote("manual_review", config),
        "section": SECTION_CONDUCT,
        "note": (
            "Bugcrowd's platform terms do not forbid automated testing and do not permit it "
            "unconditionally: automation that affects a target's integrity or availability is "
            "prohibited, an unvalidated report is rejected, and the run must stop the moment a "
            "target shows strain. The brief carries no prohibition this build recognises, so the "
            "platform's posture applies and the run carries the stop condition."
        ),
    }


def rate_entry(brief: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """The request rate a brief states as a number, or that it states none."""
    rules = bugcrowd_report.brief_rules(brief)
    value = rules.get("rate_per_second")
    if value is None:
        return {
            "state": "not_stated",
            "per_second": None,
            "quote": None,
            "section": SECTION_BRIEF,
            "note": (
                "The brief states no numeric request rate this build could read, and Bugcrowd's "
                "platform terms state none either. The run uses this repository's own rate and "
                "records it as its own; the brief may still tighten it in prose."
            ),
        }
    per_second = int(value) if float(value).is_integer() else value
    return {
        "state": "stated",
        "per_second": per_second,
        "quote": rules.get("rate_quote"),
        "section": SECTION_BRIEF,
        "note": "read from the brief's own sentence, which is quoted here",
    }


def safe_harbour_entry(engagement: Optional[Dict[str, Any]],
                       brief: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Safe harbour, from the structured field rather than from the prose."""
    status = (brief or {}).get("safe_harbor_status")
    if status is None:
        status = ((engagement or {}).get("attributes") or {}).get("safe_harbor_status")
    value = str(status or "").strip().lower()
    if value == "full":
        return {"state": "stated", "value": True, "coverage": "full",
                "quote": "The brief records safe harbour coverage: full.",
                "section": SECTION_BRIEF}
    if value == "partial":
        return {"state": "stated", "value": True, "coverage": "partial",
                "quote": "The brief records safe harbour coverage: partial.",
                "section": SECTION_BRIEF,
                "note": ("Partial coverage means the brief does not waive everything it authorises; "
                         "what it covers is in the brief's own text.")}
    return {"state": "not_stated", "value": None, "coverage": None, "quote": None,
            "section": SECTION_BRIEF,
            "note": "The brief and the engagement both record no safe harbour status."}


def build_profile(engagement: Optional[Dict[str, Any]], scope: Optional[Dict[str, Any]],
                  brief: Optional[Dict[str, Any]], *,
                  platform: str = "us", handle: Optional[str] = None,
                  retrieved_via: str = "bugcrowd_hacker_api") -> Dict[str, Any]:
    """One Bugcrowd engagement as a profile the gate, the planner and the card read."""
    engagement = engagement or {}
    attributes = engagement.get("attributes") if isinstance(engagement.get("attributes"), dict) else engagement
    code = attributes.get("code") or engagement.get("id")
    name = attributes.get("name") or code
    scope = scope or {}
    brief = brief or {}
    in_scope, out_of_scope = bugcrowd_report.target_rows(scope)
    exclusions = bugcrowd_report.exclusions(scope)
    automation = automation_entry(brief)
    rate = rate_entry(brief)
    safe = safe_harbour_entry(engagement, brief)

    identification: List[Dict[str, Any]] = [{
        "state": "not_stated",
        "value": None,
        "quote": None,
        "section": SECTION_BRIEF,
        "note": (
            "Bugcrowd publishes no structured required-header field, and the Hacker API exposes no "
            "handle, so this build does not claim a header requirement it cannot read. A brief that "
            "asks for one in prose is a gap the run record names."
        ),
    }]

    profile: Dict[str, Any] = {
        "handle": code,
        "name": name,
        "aliases": [item for item in (engagement.get("id"), attributes.get("code")) if item],
        "source": {
            "url": "https://bugcrowd.com/%s" % code if code else None,
            "fetched_at": None,
            "retrieved_via": retrieved_via,
            # No snapshot: this profile was not read out of a saved policy text.
            # program_profiles skips the quote check when there is no snapshot.
            "snapshot": None,
            "engagement_id": engagement.get("id"),
            "platform": platform,
            "scope_last_updated_at": scope.get("last_updated_at"),
            "vrt_version": scope.get("vrt_version"),
            "brief_version_id": brief.get("version_id"),
            "brief_published_at": brief.get("published_at"),
        },
        "automation": automation,
        "request_rate": rate,
        "identification": identification,
        "testing_window": {
            "state": "not_stated",
            "quote": None,
            "section": SECTION_BRIEF,
            "note": (
                "The brief carries the engagement's window as prose and as dates on the engagement "
                "itself; this build does not read a testing window out of the text."
            ),
        },
        "safe_harbour": safe,
        "required_headers": {
            "headers": {},
            "problems": [],
            "section": SECTION_BRIEF,
            "explicitly_none": True,
            "note": (
                "Bugcrowd publishes no structured header requirement. Nothing is sent as an "
                "identification header for a Bugcrowd engagement unless the researcher adds it."
            ),
        },
        "bugcrowd": {
            "engagement_id": engagement.get("id"),
            "code": code,
            "state": attributes.get("state"),
            "engagement_type": attributes.get("engagement_type"),
            "industry": attributes.get("industry"),
            "platform": platform,
            "safe_harbor_status": (brief.get("safe_harbor_status") or attributes.get("safe_harbor_status")),
            "collaboration_enabled": brief.get("collaboration_enabled"),
            "disclosure": brief.get("disclosure"),
            "reward_range": brief.get("reward_range"),
            "vrt_version": scope.get("vrt_version"),
            "scope_counts": {
                "in_scope": len(in_scope),
                "out_of_scope": len(out_of_scope),
                "vrt_exclusions": len(exclusions),
            },
            "automation_forbidden_by_brief": automation.get("state") == program_profiles.AUTOMATION_FORBIDDEN,
            "automation_phrases": bugcrowd_report.brief_rules(brief).get("forbidden_phrases") or [],
            "brief_rate_per_second": rate.get("per_second"),
            "brief_rate_quote": rate.get("quote"),
            "brief_versions": {"version_id": brief.get("version_id"),
                               "published_at": brief.get("published_at")},
            "handle_supplied": handle,
        },
    }
    notes = [
        "Bugcrowd's program brief supersedes the platform terms, so the brief's own automation rule "
        "was read first and the platform's posture applies only where the brief is silent.",
    ]
    if not brief:
        notes.append("The engagement returned no brief, so the profile carries no brief facts and the "
                     "platform's posture decides.")
    profile["notes"] = notes
    return profile


def headers_of(profile: Optional[Dict[str, Any]]) -> Tuple[Dict[str, str], List[str]]:
    block = (profile or {}).get("required_headers") or {}
    return dict(block.get("headers") or {}), list(block.get("problems") or [])


def rate_per_second(profile: Optional[Dict[str, Any]]) -> Optional[Any]:
    entry = (profile or {}).get("request_rate") or {}
    value = entry.get("per_second")
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) else None


def describe(profile: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """A short, readable summary for a card."""
    if not profile:
        return None
    block = profile.get("bugcrowd") or {}
    return {
        "platform": "bugcrowd",
        "handle": profile.get("handle"),
        "name": profile.get("name"),
        "state": block.get("state"),
        "safe_harbour": (profile.get("safe_harbour") or {}).get("coverage"),
        "automation": (profile.get("automation") or {}).get("state"),
        "rate_per_second": rate_per_second(profile),
        "scope": block.get("scope_counts"),
        "vrt_version": block.get("vrt_version"),
    }
