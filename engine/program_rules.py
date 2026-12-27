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
# A class between the two: a tool that sends one request and reads the answer,
# with no payload set and no sweep. A program that forbids "automated tools or
# scanners" has forbidden the scanner, not the single request a person makes by
# hand, so this class is exempt from that prohibition and from nothing else.
# Without it a program that says one sentence about scanners is a dead end, and
# the passive work its policy still allows never happens.
CLASS_PASSIVE = "passive"

# The categories that bind every class which puts a request on the wire. A
# program that accepts reports and not testing has forbidden the passive request
# too; a program that forbids scanners has not.
BINDS_EVERY_NETWORK_CLASS = frozenset({"report_only"})

# The classes that sentence binds. The offline class is here for the same reason
# the passive one is: "we accept reports, not testing" is a statement about
# whether work is done on the program's behalf at all, and reading a file from
# its application is work done on its behalf. A ban on automated scanners is a
# different sentence and does not reach either class.
BINDS_EVERY_CLASS = frozenset({CLASS_PASSIVE, CLASS_OFFLINE})


def load_rules(path: Optional[str] = None) -> Dict[str, Any]:
    with open(path or RULES_FILE, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    payload.setdefault("patterns", [])
    payload.setdefault("tool_classes", {})
    payload.setdefault("default_tool_class", CLASS_AUTOMATED)
    return payload


def tool_class(tool_id: Optional[str], rules: Optional[Dict[str, Any]] = None) -> str:
    """Which class of tool this is: automated, passive or offline.

    Read from config/program_rules.json rather than guessed from a tool's name:
    the list is the decision, and a tool that is not on it is automated, which is
    the direction that refuses rather than the one that permits.
    """
    rules = rules or load_rules()
    classes = rules.get("tool_classes", {}) or {}
    if tool_id:
        if tool_id in set(classes.get("offline") or []):
            return CLASS_OFFLINE
        if tool_id in set(classes.get("passive") or []):
            return CLASS_PASSIVE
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


# A list item ends a sentence. Extending a quote into the next bullet joined mapbox's "Do not
# use security scanners" to the next rule's "please use test accounts", and the joined sentence
# was then read as a polite request rather than the prohibition it is.
_NEXT_LIST_ITEM = re.compile(r"^\s*(?:[-*+\u2022\u00b7]|\d+[.)])\s")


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
    if (len(sentence) < 160 and following and not following.startswith("#")
            and not _NEXT_LIST_ITEM.match(following)):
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
    if tool == CLASS_PASSIVE:
        # A passive tool is exempt from the scanner ban, and the ban is the only
        # thing a recorded posture carries. With no policy text to read, the
        # posture still says whether the program forbids scanners; it does not say
        # anything about a single request, so the exemption holds and the verdict
        # says where it came from.
        if generic["status"] == "unknown" and profile is not None:
            posture = program_profiles.automation_verdict(profile)
            if posture is not None and posture.get("status") == "allowed":
                # A recorded permission is a permission for the request classes too.
                return {
                    "status": "allowed",
                    "reason": None,
                    "message": None,
                    "matches": [],
                    "tool_class": tool,
                    "decided_by": "profile",
                    "profile": profile.get("handle"),
                    "quote": posture.get("quote"),
                }
            if posture is not None and posture.get("status") == "blocked":
                return {
                    "status": "allowed",
                    "reason": None,
                    "message": None,
                    "matches": [],
                    "tool_class": tool,
                    "decided_by": "profile",
                    "profile": profile.get("handle"),
                    "exempted_by_class": True,
                    "exemption_note": (
                        "The program's recorded posture forbids automated tools. This tool "
                        "sends one request and reads the answer, so it is exempt from that "
                        "sentence and from nothing else."),
                    "quote": posture.get("quote"),
                }
        generic["decided_by"] = "rules"
        return generic
    if tool not in (CLASS_AUTOMATED, CLASS_OFFLINE):
        generic["decided_by"] = "rules"
        return generic

    verdict = program_profiles.automation_verdict(profile) if profile is not None else None
    if verdict is None:
        # No profile, or a profile that says the policy is silent about
        # automation. The keyword reader is the only reading there is, and what
        # it says about silence is the whole question: `allowed` from the keyword
        # reader means no prohibition was found, which is not a program saying
        # yes. The guard that decides this is program_matrix.automation_reading,
        # the same one the matrix has always used, called here rather than copied
        # so the two surfaces cannot drift into answering the same text
        # differently.
        return _with_silence_guard(generic, policy, handle,
                                   profile.get("handle") if profile else None, tool)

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

    One case is not the caller's to accept: a profile read longer ago than
    `FRESH_FOR_HOURS` that this run did not re-read. There the reading is not old
    evidence of a permission, it is a reading nobody has checked against the
    policy as it stands, and consent to a last-known permission is not consent to
    one that was never confirmed. The step stops, with the reason named.
    """
    from . import program_profiles

    if decided.get("posture_current"):
        return
    if verdict.get("state") != program_profiles.AUTOMATION_ALLOWED:
        return
    reason = decided.get("posture_reason") or "changed"
    if reason in ("expired", "undated", "changed_quote"):
        decided["status"] = "blocked"
        decided["reason"] = {"expired": "profile_expired",
                             "undated": "profile_undated",
                             "changed_quote": "profile_changed"}[reason]
        decided["message"] = decided.get("posture_note") or ""
        decided["attested"] = False
        decided["attestation_note"] = None
        if decided.get("matches"):
            decided["matches"][0]["category"] = decided["reason"]
        return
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

    Three ways it is not current: the live policy no longer carries the sentence
    the profile was built from, the profile was read more than a day ago and was
    not re-read against the text this run read, or there was no live policy to
    read. Each is recorded on the decision, and each puts the date in the
    message, because a refusal that quotes a policy as it no longer stands has to
    say so.
    """
    from . import program_profiles

    stale = program_profiles.drift(profile, policy)
    fresh = program_profiles.freshness(profile, policy)
    live = bool(policy and policy.strip())
    decided["profile_freshness"] = fresh
    decided["posture_current"] = not stale and live and fresh.get("fresh") is True
    decided["profile_stale"] = stale
    if stale:
        decided["posture_reason"] = "changed"
        note = program_profiles.last_known_note(
            profile, "The live policy has changed since this profile was read."
        )
    elif fresh.get("state") == program_profiles.FRESHNESS_EXPIRED:
        # Dated, older than the freshness limit, and nothing was read for this run
        # to re-read it against. This is the state the step stops on.
        decided["posture_reason"] = "expired"
        note = fresh.get("note")
    elif fresh.get("state") == program_profiles.FRESHNESS_UNDATED:
        # A reading with no date cannot be shown to be old, and it cannot be shown
        # to be current either. The age rule does not fire on it, so it keeps the
        # last-known treatment: the caller's consent, recorded. The note says the
        # reading carries no date, which is the fact that puts it here.
        decided["posture_reason"] = "undated"
        note = fresh.get("note")
    elif fresh.get("state") == program_profiles.FRESHNESS_CHANGED:
        decided["posture_reason"] = "changed_quote"
        note = fresh.get("note")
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


# The status a silent or unreadable policy resolves to. It is "unknown" on
# purpose: the route refuses anything that is not "allowed" unless the caller
# attests, so this is the word that stops a run rather than the word that starts
# one. `reason` names which reading produced it.
SILENCE_STATUS = "unknown"

_SILENCE_MESSAGES = {
    "unstated": (
        "This program's policy was read and does not say whether automated testing is "
        "allowed. Silence is not permission, so the run is refused until a person decides "
        "it%s"),
    "manual": (
        "This program's policy restricts something without saying whether automated "
        "testing is allowed, so whether a run may start is a question for a person and not "
        "a reading of this text%s"),
}


def _with_silence_guard(generic: Dict[str, Any], policy: Optional[str],
                        handle: Optional[str],
                        profile_handle: Optional[str] = None,
                        tool: Optional[str] = None) -> Dict[str, Any]:
    """A keyword verdict, put through the guard that refuses to read silence as a yes.

    The generic reader returns `allowed` when it finds no prohibition. That is a
    fact about the patterns, not about the program: a policy that never mentions
    automation produces no prohibition for the patterns to find. The guard turns
    that into a refusal, and only a policy that mentions automation and states no
    prohibition stays allowed.
    """
    from . import program_matrix

    if tool == CLASS_OFFLINE:
        # A rule about automated scanners does not reach a tool that reads a file and sends
        # nothing. The question this guard asks - may an automated run start - is not this
        # class's question, and the patterns that do bind it, report_only among them, have
        # already answered in `generic`. Reading the policy's scanner ban as a reason this
        # class is unstated would refuse work no sentence in the policy forbids.
        generic["decided_by"] = "rules"
        generic["exempted_by_class"] = True
        return generic

    reading = program_matrix.automation_reading(policy, generic, handle=handle)
    generic["decided_by"] = "rules"
    generic["profile_silent"] = True
    generic["profile"] = profile_handle
    generic["automation_reading"] = reading
    if reading.get("silent_policy"):
        # Two rules meet on this one policy and they are not the same rule. The program
        # owner's: permitted when the text was read and contains no automation prohibition,
        # which is the answer the badge and the matrix give. And the run gate's, set earlier
        # and encoded in the step policy and its tests: a policy that does not address the
        # question is not permission, and the decision is the person's. The reader's answer
        # is `allowed` and it travels as such in `automation_reading`; the gate keeps asking.
        # If the gate should take the owner's rule too, that is a decision to make on
        # purpose, not a side effect of the badge changing.
        generic.update(
            status=SILENCE_STATUS,
            reason="policy_unstated",
            message=_SILENCE_MESSAGES["unstated"] % "",
            automation_reading=reading)
        return generic
    if reading["value"] == "allowed":
        if generic.get("status") == "blocked" and reading.get("limit_only"):
            # The sentence the reader matched caps the rate rather than banning the
            # method, so the block it produced was the wrong shape. The run is allowed
            # and the sentence travels as the condition that binds it.
            quote = reading.get("quote")
            generic.update(
                status="allowed",
                reason="policy_rate_limit",
                message=("This program's policy limits automated testing by rate rather "
                         "than forbidding it: \"%s\"" % (quote or "")),
                rate_condition=quote,
                automation_reading=reading)
            return generic
        return generic
    if reading["value"] == "restricted" and generic.get("status") != "blocked":
        generic.update(
            status="blocked",
            reason="policy_non_automated_only",
            message=("This program's policy permits non-automated testing, so an automated "
                     "run is restricted rather than permitted: \"%s\""
                     % (reading.get("quote") or "")),
            automation_reading=reading)
        return generic
    if reading.get("requirement_only"):
        generic.update(
            status=SILENCE_STATUS,
            reason="policy_requirement_not_ban",
            message=("The sentence this program's policy matched asks for something in the "
                     "report rather than forbidding automated testing: \"%s\""
                     % (reading.get("quote") or "")),
            automation_reading=reading)
        return generic
    if reading.get("not_a_rule"):
        # The matched sentence has no predicate: a list item, not a rule. The block it
        # produced asserted a stance the policy never took, so it becomes the question
        # it always was rather than a refusal dressed as a reading.
        generic.update(
            status=SILENCE_STATUS,
            reason="policy_fragment",
            message=("The sentence this program's policy matched is a fragment rather "
                     "than a rule, so it neither forbids nor permits automated testing: "
                     "\"%s\"" % (reading.get("quote") or "")),
            automation_reading=reading)
        return generic
    if generic.get("status") == "blocked":
        # A prohibition the reader found stands, whatever it is about. Refusing is
        # the safe direction, and the reading travels beside it so a surface that
        # wants to distinguish "bans scanners" from "bans something else" can.
        return generic
    if generic.get("status") == "unknown":
        # Already refusing, with words of its own about there being no text.
        return generic
    if reading.get("permission_excludes_automated"):
        # A permission that excludes the automated case permits the opposite of what it looks
        # like it permits: bookingcom's "you can use a real account (except for automated
        # testing)". Not a permission, and not silence either.
        quote = reading.get("quote")
        generic.update(
            status=SILENCE_STATUS,
            reason="policy_permission_excludes_automated",
            message=("This program's policy permits something while excluding automated "
                     "testing from the permission%s")
            % ((': "%s"' % quote) if quote else ""),
            automation_reading=reading)
        return generic
    if reading.get("no_permission_stated"):
        # The policy names automation in a sentence the reader did not resolve into a
        # prohibition, and nothing in it permits a run. A question for a person, with a
        # reason of its own so the record can tell it apart from a policy that never
        # mentions automation at all - which is permitted, not refused.
        quote = reading.get("quote")
        generic.update(
            status=SILENCE_STATUS,
            reason="policy_unrecognised_rule",
            message=("This program's policy mentions automated testing in a sentence this "
                     "reader did not read as a prohibition, and no sentence permits one, so "
                     "what it allows could not be resolved%s")
            % ((': "%s"' % quote) if quote else ""),
            automation_reading=reading)
        return generic
    quote = reading.get("quote")
    detail = (': "%s"' % quote) if quote else ""
    generic.update(
        status=SILENCE_STATUS,
        reason="policy_%s" % reading["value"],
        message=_SILENCE_MESSAGES.get(reading["value"], _SILENCE_MESSAGES["unstated"]) % detail,
    )
    return generic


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
        applies_to = pattern.get("applies_to")
        if applies_to and applies_to != tool:
            # A prohibition of automated scanners is a prohibition of the scanner,
            # so a passive tool - one request, read the answer - is not what that
            # sentence forbids. A rule that forbids testing altogether is, and it
            # binds every class that puts a request on the wire.
            if not (tool in BINDS_EVERY_CLASS
                    and pattern.get("category") in BINDS_EVERY_NETWORK_CLASS):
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
