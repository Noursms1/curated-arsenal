# -*- coding: utf-8 -*-
"""The program's own rules, checked before a tool runs.

Scope answers "may this target be tested". This answers "may this kind of tool
be used at all". A program that says "DO NOT use automated tools or scanners"
has not forbidden a target, it has forbidden the method, and a scan that ignores
that produces a report the program will close.

Nothing here guesses. Every pattern lives in config/program_rules.json, matches
the program's own words, and the matched phrase plus its sentence are returned so
a refusal can quote the rule it hit.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_FILE = os.path.join(BASE_DIR, "config", "program_rules.json")

CLASS_AUTOMATED = "automated"
CLASS_OFFLINE = "offline"


def load_rules(path: Optional[str] = None) -> Dict[str, Any]:
    with open(path or RULES_FILE, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    payload.setdefault("patterns", [])
    payload.setdefault("tool_classes", {})
    payload.setdefault("default_tool_class", CLASS_AUTOMATED)
    return payload


def tool_class(tool_id: Optional[str], rules: Optional[Dict[str, Any]] = None) -> str:
    rules = rules or load_rules()
    offline = set(rules.get("tool_classes", {}).get("offline", []) or [])
    if tool_id and tool_id in offline:
        return CLASS_OFFLINE
    return rules.get("default_tool_class") or CLASS_AUTOMATED


def compile_phrase(phrase: str) -> "re.Pattern[str]":
    """One phrase from a config file as a case-insensitive matcher.

    A phrase is literal words, and any run of spaces in it matches any run of
    whitespace, so a policy that wraps a line still matches. A phrase that
    starts with "re:" is a regular expression, for the wordings a list of
    literals cannot cover. Both files of patterns use this, so a phrase behaves
    the same whether it refuses a run or only appears on the brief.
    """
    if phrase.startswith("re:"):
        return re.compile(phrase[3:], re.I)
    return re.compile(r"\b" + re.escape(phrase).replace(r"\ ", r"\s+") + r"\b", re.I)


def sentence_around(text: str, start: int, end: int) -> str:
    """Public name for the sentence extractor, so the brief quotes the same way."""
    return _sentence_around(text, start, end)


def _sentence_around(text: str, start: int, end: int) -> str:
    """The sentence the matched phrase sits in, plus the next one when short.

    Programs usually state the rule and its consequence in two sentences ("DO NOT
    use automated tools or scanners. Reports as such will be closed as N/A."),
    and quoting only the first would drop the part that matters.
    """
    left = max(text.rfind("\n", 0, start), text.rfind(". ", 0, start), text.rfind("! ", 0, start))
    right_candidates = [
        pos for pos in (text.find("\n", end), text.find(". ", end), text.find("! ", end)) if pos != -1
    ]
    right = min(right_candidates) if right_candidates else len(text)
    sentence = text[left + 1 : right + 1].strip()
    following = text[right + 1 :].lstrip() if right < len(text) - 2 else ""
    # Never extend across a heading: the next section is a different rule.
    if len(sentence) < 160 and following and not following.startswith("#"):
        extra_candidates = [
            pos for pos in (following.find("\n"), following.find(". "), following.find("! ")) if pos != -1
        ]
        extra = following[: (min(extra_candidates) + 1) if extra_candidates else len(following)]
        sentence = (sentence + " " + extra).strip()
    return re.sub(r"\s+", " ", sentence)[:400]


def check(
    policy: Optional[str],
    instructions: Optional[List[str]] = None,
    tool: str = CLASS_AUTOMATED,
    rules: Optional[Dict[str, Any]] = None,
    profile: Optional[Dict[str, Any]] = None,
    handle: Optional[str] = None,
    allow_attested: bool = False,
) -> Dict[str, Any]:
    """Whether this class of tool may run under these rules.

    Returns status "allowed", "blocked" or "unknown". "unknown" means there was
    no rule text to check at all, which is not the same as a program with no
    restrictions and must never be reported as one.

    A program profile is consulted first and wins: it is one program read
    properly, with a quote per field, so it beats a keyword rule written for
    every program at once. When the profile is silent about automation, or there
    is none, the patterns in config/program_rules.json decide exactly as before.
    The generic matches are still returned beside a profile decision, so an
    override can be seen rather than guessed at.

    A profile with a posture decides it even when the live policy has moved past
    the sentence the profile was built from, or could not be read at all. The
    decision is then marked as the last posture read, with its date. The
    alternative, handing the decision back to the keyword rules, lets a program
    rewrite one paragraph and silently re-permit the runs it prohibits.

    One case needs the caller's consent rather than a decision: a last posture of
    "allowed" that may no longer hold. Refusing is the safe direction, so it runs
    only when allow_attested is set, the same opt-in an unverified scope uses,
    and the run is then recorded as attested. A last posture of forbidden or
    needs_validation needs no consent.
    """
    rules = rules or load_rules()
    from . import program_profiles

    if profile is None and handle:
        profile = program_profiles.get_profile(handle)

    generic = _generic_check(policy, instructions, tool, rules)
    if profile is None or tool != CLASS_AUTOMATED:
        generic["decided_by"] = "rules"
        return generic

    verdict = program_profiles.automation_verdict(profile)
    if verdict is None:
        # The profile has no automation posture (or says the policy is silent),
        # so the patterns are the only reading there is. Say so rather than
        # presenting a keyword hit as the program's own settled rule.
        generic["decided_by"] = "rules"
        generic["profile_silent"] = True
        generic["profile"] = profile.get("handle")
        return generic

    decided: Dict[str, Any] = {
        "status": verdict["status"],
        "reason": verdict["reason"],
        "message": verdict.get("message"),
        "matches": [
            {
                "id": verdict.get("rule_id"),
                "category": verdict.get("reason"),
                "phrase": None,
                "sentence": verdict.get("quote"),
                "section": verdict.get("section"),
                "source": "profile",
            }
        ]
        if verdict.get("quote")
        else [],
        "tool_class": tool,
        "decided_by": "profile",
        "profile": profile.get("handle"),
        "profile_state": verdict.get("state"),
        "needs_validation": bool(verdict.get("needs_validation")),
        # Always present, so a caller reads the same shape whether or not this run
        # stands on a last-known permission.
        "attested": False,
        "attestation_note": None,
        "requirement": verdict.get("quote") if verdict.get("needs_validation") else None,
        "generic_status": generic["status"],
        "generic_matches": generic["matches"],
        # What the generic rules would have done, kept so an override is visible.
        "overridden": [
            {
                "id": match.get("id"),
                "category": match.get("category"),
                "phrase": match.get("phrase"),
                "sentence": match.get("sentence"),
            }
            for match in generic["matches"]
        ],
    }
    _mark_posture(decided, profile, policy)
    _stale_permission(decided, verdict, profile, allow_attested)
    return _floor(decided, verdict)


def _stale_permission(
    decided: Dict[str, Any],
    verdict: Dict[str, Any],
    profile: Dict[str, Any],
    allow_attested: bool,
) -> None:
    """A permission that may no longer hold runs only on the caller's say-so.

    The posture was "allowed" when the profile was read, and the policy has
    changed or could not be read since. Nothing here can say it still holds, so
    the run needs the caller to accept the last reading, and the record says the
    run stood on it. Without that, the refusal carries the same sentence.
    """
    from . import program_profiles

    if decided.get("posture_current"):
        return
    if verdict.get("state") != program_profiles.AUTOMATION_ALLOWED:
        return
    reason = decided.get("posture_reason") or "changed"
    sentence = program_profiles.stale_permission_note(profile, reason)
    decided["attestation_note"] = sentence
    decided["attested"] = bool(allow_attested)
    if allow_attested:
        decided["message"] = "%s %s" % (decided["message"], sentence) if decided.get("message") else sentence
        return
    decided["status"] = "blocked"
    decided["reason"] = "profile_stale_attested_required"
    decided["message"] = sentence
    if decided.get("matches"):
        decided["matches"][0]["category"] = "profile_stale_attested_required"


def _mark_posture(
    decided: Dict[str, Any], profile: Dict[str, Any], policy: Optional[str]
) -> None:
    """Say whether this posture is a reading of the live policy or the last one.

    Two ways it is not current: the live policy no longer carries the sentence
    the profile was built from, or there was no live policy to read. Both are
    recorded on the decision, and both put the date in the message, because a
    refusal that quotes a policy as it no longer stands has to say so.
    """
    from . import program_profiles

    stale = program_profiles.drift(profile, policy)
    live = bool(policy and policy.strip())
    decided["posture_current"] = not stale and live
    decided["profile_stale"] = stale
    if stale:
        decided["posture_reason"] = "changed"
        note = program_profiles.last_known_note(
            profile, "The live policy has changed since this profile was read."
        )
    elif not live:
        decided["posture_reason"] = "unreadable"
        note = program_profiles.last_known_note(profile, "The live policy could not be read.")
    else:
        decided["posture_reason"] = None
        note = None
    decided["posture_note"] = note
    if note and decided.get("message"):
        decided["message"] = "%s %s" % (decided["message"], note)


def _floor(decided: Dict[str, Any], verdict: Dict[str, Any]) -> Dict[str, Any]:
    """A profile's prohibition or validation requirement is a floor.

    Nothing downstream may turn it into a plain permission: a keyword reading, a
    stale policy or an unreadable one can add a refusal, never remove one. This
    is the last statement of that rule, so no later change to the branches above
    can quietly upgrade a program that prohibits automated testing.
    """
    from . import program_profiles

    state = verdict.get("state")
    if state == program_profiles.AUTOMATION_FORBIDDEN:
        decided["status"] = "blocked"
        decided["needs_validation"] = False
    elif state == program_profiles.AUTOMATION_NEEDS_VALIDATION:
        decided["needs_validation"] = True
        decided["requirement"] = verdict.get("quote")
    return decided


def _generic_check(
    policy: Optional[str],
    instructions: Optional[List[str]],
    tool: str,
    rules: Dict[str, Any],
) -> Dict[str, Any]:
    """The keyword reading of the policy, on its own."""
    texts: List[tuple] = []
    if policy and policy.strip():
        texts.append(("policy", policy))
    for instruction in instructions or []:
        if instruction and str(instruction).strip():
            texts.append(("asset instruction", str(instruction)))
    if not texts:
        return {
            "status": "unknown",
            "reason": "no_policy_text",
            "message": "The program published no rule text this check could read, so whether "
            "an automated tool is allowed is unknown.",
            "matches": [],
            "tool_class": tool,
        }

    matches: List[Dict[str, Any]] = []
    for pattern in rules["patterns"]:
        if pattern.get("applies_to") and pattern["applies_to"] != tool:
            continue
        for phrase in pattern.get("phrases", []):
            expression = compile_phrase(phrase)
            for source, text in texts:
                found = expression.search(text)
                if not found:
                    continue
                matches.append(
                    {
                        "id": pattern.get("id"),
                        "category": pattern.get("category"),
                        "phrase": found.group(0),
                        "sentence": _sentence_around(text, found.start(), found.end()),
                        "source": source,
                    }
                )
                break
    if not matches:
        return {"status": "allowed", "reason": None, "message": None, "matches": [], "tool_class": tool}
    first = matches[0]
    return {
        "status": "blocked",
        "reason": first["category"],
        "message": "Program rules forbid this: \"%s\" (%s)." % (first["sentence"], first["source"]),
        "matches": matches,
        "tool_class": tool,
    }
