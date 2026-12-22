# -*- coding: utf-8 -*-
"""Bugcrowd's terms as a gate, and the record it leaves behind.

Intigriti's gate is an attestation about disclosure, because its code of conduct
asks the researcher to say when and how AI was used. Bugcrowd's rule is a
different shape, and reading it as the same one would ask a question Bugcrowd
does not ask:

  * the GenAI section of the Code of Conduct permits the tools and then requires
    that the researcher **manually review and validate** any report created with
    their help before submitting it, with the consequence stated in the same
    breath: reports submitted without human review are subject to rejection. So
    the condition is an attestation of review, not a narrative of use;
  * the same section requires that no confidential program information reaches
    the tool, which is a condition on the tool's use rather than on the report;
  * the automation rule is not a permission and not a prohibition: the Standard
    Disclosure Terms say that if you notice performance degradation on the target
    systems you must immediately suspend all use of automated tools. That is an
    obligation that lives during the run, so it is carried here as a rate and a
    stop condition the runner enforces, not as a checkbox a person ticks once.

And one structural rule that is Bugcrowd's alone: the program brief supersedes
the platform terms. So a brief that forbids automated tools outranks the
platform's sentence, and this module reads the brief's own verdict before it
applies the platform's floor.

What the gate refuses is what the binding documents make impossible:

  * a run or a report with no review attestation, because the platform says an
    unreviewed report is rejected and that a researcher whose submissions are
    attributable to automated or AI-generated activity without sufficient
    validation may be suspended;
  * a report created with GenAI help whose confidentiality condition is not
    attested;
  * more unvalidated reports in one run than the cap, because the enforcement is
    counted in invalid reports: the gate refuses the volume rather than warning
    about it.

The staff post of 10 March 2026 that states those numbers is context, not a
term. It is quoted in the refusal because it is where the numbers come from, and
it is labelled as context in `config/bugcrowd.json` and in the message, so no one
reads a blog post as a rule.
"""
from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(BASE_DIR, "config", "bugcrowd.json")

ALLOWED = "allowed"
BLOCKED = "blocked"

REASON_REQUIRED = "bugcrowd_attestation_required"
REASON_UNREADABLE = "bugcrowd_attestation_unreadable"
REASON_NOT_REVIEWED = "bugcrowd_human_review_required"
REASON_AI_UNSTATED = "bugcrowd_ai_use_unstated"
REASON_CONFIDENTIALITY = "bugcrowd_confidentiality_required"
REASON_VOLUME = "bugcrowd_unvalidated_volume"
REASON_BRIEF_FORBIDS = "bugcrowd_brief_forbids_automation"

_CACHE: Dict[str, Any] = {}


def load(path: Optional[str] = None) -> Dict[str, Any]:
    """The Bugcrowd facts, read once per process."""
    target = path or CONFIG_PATH
    if target in _CACHE:
        return _CACHE[target]
    with open(target, "r", encoding="utf-8") as handle:
        payload = json.load(handle)
    _CACHE[target] = payload
    return payload


def questions(config: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
    return list(((config or load()).get("attestation") or {}).get("questions") or [])


def ai_bullets(config: Optional[Dict[str, Any]] = None) -> Dict[str, Dict[str, Any]]:
    block = (config or load()).get("code_of_conduct") or {}
    return {str(item.get("id")): item for item in block.get("ai_bullets") or []}


def quote(quote_id: str, config: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """The binding terms' own words for one requirement."""
    config = config or load()
    # The Standard Disclosure Terms first: three of their ids are the same words
    # the Code of Conduct uses for a different sentence, and a refusal has to quote
    # the document it is enforcing.
    if quote_id in ("automation", "scope_rule", "poc_hosting", "brief_supersedes"):
        terms = (config.get("standard_disclosure_terms") or {}).get(quote_id) or {}
        if terms.get("quote"):
            return str(terms.get("quote"))
    item = ai_bullets(config).get(quote_id)
    if item:
        return str(item.get("text"))
    for rule in ((config.get("code_of_conduct") or {}).get("other_rules") or []):
        if str(rule.get("id")) == quote_id:
            return str(rule.get("text"))
    return None


def source_url(quote_id: Optional[str] = None, config: Optional[Dict[str, Any]] = None) -> str:
    """The document a requirement is read from, so a refusal names its source."""
    config = config or load()
    sources = config.get("sources") or {}
    if quote_id in ("automation", "scope_rule", "poc_hosting", "brief_supersedes"):
        key = "standard_disclosure_terms"
    else:
        key = "code_of_conduct"
    return str(((sources.get(key) or {}).get("url")) or "")


def is_bugcrowd(profile: Optional[Dict[str, Any]]) -> bool:
    """Whether this program profile came from Bugcrowd's Hacker API."""
    if not profile:
        return False
    if profile.get("bugcrowd"):
        return True
    source = profile.get("source") or {}
    return str(source.get("retrieved_via") or "") in ("bugcrowd_hacker_api",)


def _as_answer(value: Any) -> Optional[bool]:
    """A boolean answer, or None when the caller wrote something else."""
    return value if isinstance(value, bool) else None


def normalise(raw: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], List[str]]:
    """The attestation as the questions ask it, and every field that was not an answer."""
    answers: Dict[str, Any] = {}
    problems: List[str] = []
    payload = raw if isinstance(raw, dict) else {}
    for question in questions():
        key = str(question.get("id"))
        if key not in payload:
            continue
        value = payload.get(key)
        answer = _as_answer(value)
        if answer is None:
            problems.append("%s was not a boolean (%r)" % (key, value))
            continue
        answers[key] = answer
    return answers, problems


def verdict(attestation: Optional[Dict[str, Any]],
            config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Whether the platform's terms allow this run or this report, and why.

    `attestation` is the caller's own answers. A missing attestation is a
    refusal; it is not read as "no AI was used", because the researcher is the
    only one who knows that and the platform's rule turns on it.
    """
    config = config or load()
    answers, problems = normalise(attestation)
    result: Dict[str, Any] = {
        "status": ALLOWED,
        "reason": None,
        "message": None,
        "answers": answers,
        "problems": problems,
        "ai_used": answers.get("ai_used"),
        "human_reviewed": answers.get("human_reviewed"),
        "confidentiality_kept": answers.get("confidentiality_kept"),
        "quotes": [],
        "source": source_url(config=config),
        "enforcement": ((config.get("enforcement") or {}).get("unvalidated_volume") or {}).get("quote"),
    }

    def block(reason: str, message: str, quote_ids: List[str]) -> Dict[str, Any]:
        result.update(status=BLOCKED, reason=reason, message=message)
        result["quotes"] = [
            {"id": quote_id, "text": quote(quote_id, config)} for quote_id in quote_ids
        ]
        return result

    if not attestation:
        return block(
            REASON_REQUIRED,
            "This is a Bugcrowd engagement, and its Code of Conduct requires the researcher to "
            "manually review and validate any report created with the help of a GenAI tool before "
            "submitting it, and to keep program information away from that tool. Nothing was "
            "attested for this run: \"%s\"" % (quote("manual_review", config) or ""),
            ["manual_review", "confidentiality_of_data"],
        )
    if problems:
        return block(
            REASON_UNREADABLE,
            "The attestation for this run could not be read: %s. An answer has to be a real answer "
            "(true or false), because the terms are read against it." % "; ".join(problems),
            ["manual_review"],
        )
    if answers.get("human_reviewed") is not True:
        return block(
            REASON_NOT_REVIEWED,
            "This cannot go ahead as attested. Bugcrowd requires the researcher to review and "
            "validate the report before submitting it, and reports submitted without human review "
            "are subject to rejection: \"%s\"" % (quote("manual_review", config) or ""),
            ["manual_review"],
        )
    if "ai_used" not in answers:
        return block(
            REASON_AI_UNSTATED,
            "Whether a GenAI tool was used was not answered. The code of conduct's conditions apply "
            "to the tool's use - confidentiality of program information, and the review of anything "
            "it helped write - so the answer decides which of them are checked, and silence is not "
            "an answer: \"%s\"" % (quote("confidentiality_of_data", config) or ""),
            ["confidentiality_of_data"],
        )
    if answers.get("ai_used") is True and answers.get("confidentiality_kept") is not True:
        return block(
            REASON_CONFIDENTIALITY,
            "A GenAI tool was used and the confidentiality condition is not attested. The code of "
            "conduct allows the tool only in a manner that avoids disclosure of confidential "
            "information: \"%s\"" % (quote("confidentiality_of_data", config) or ""),
            ["confidentiality_of_data", "confidentiality_of_findings"],
        )

    result["quotes"] = [
        {"id": key, "text": value.get("text")}
        for key, value in ai_bullets(config).items()
        if value.get("gate") in ("blocking", "recorded")
    ]
    return result


def volume_verdict(submissions: Any, attestation: Optional[Dict[str, Any]] = None,
                   config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Whether this many reports may go toward submission from one run.

    The platform's enforcement is counted in invalid reports, and the one public
    statement of the count is a staff post: ten consecutive invalid reports puts
    an account under review, and submissions attributable to automated or
    AI-generated activity without sufficient validation may bring a 30-day
    suspension. A gate that warned about that would be a gate that lets a run
    walk a researcher into it, so this one refuses instead: the run may carry at
    most the configured number of reports, and every one of them has to carry its
    own validation attestation.
    """
    config = config or load()
    block = (config.get("enforcement") or {}).get("unvalidated_volume") or {}
    cap = int(block.get("cap") or 3)
    items = [item for item in (submissions or []) if isinstance(item, dict)]
    result: Dict[str, Any] = {
        "status": ALLOWED,
        "reason": None,
        "message": None,
        "cap": cap,
        "count": len(items),
        "unattested": [],
        "quote": block.get("quote"),
        "context_quote": block.get("context_quote"),
        "context_source": block.get("context_source"),
        "context_status": block.get("context_status"),
        "source": source_url(config=config),
        "cap_note": block.get("cap_note"),
    }
    if not items:
        result.update(status=BLOCKED, reason=REASON_VOLUME,
                      message="no findings were given, so there is nothing to submit")
        return result
    for index, item in enumerate(items):
        answers = item.get("attestation") if isinstance(item.get("attestation"), dict) else attestation
        one = verdict(answers, config)
        if one.get("status") != ALLOWED:
            result["unattested"].append({
                "index": index,
                "finding": item.get("finding_id") or item.get("title"),
                "reason": one.get("reason"),
            })
    if result["unattested"]:
        result.update(
            status=BLOCKED,
            reason=REASON_VOLUME,
            message=("%d of %d report(s) carry no validation attestation. The platform rejects a "
                     "report submitted without human review, and counts invalid reports toward "
                     "enforcement: \"%s\""
                     % (len(result["unattested"]), len(items), block.get("quote") or "")),
        )
        return result
    if len(items) > cap:
        result.update(
            status=BLOCKED,
            reason=REASON_VOLUME,
            message=("%d reports in one run is above the cap of %d this build will carry toward "
                     "submission. The enforcement is counted in invalid reports - \"%s\" (%s) - and "
                     "a run that cannot produce a fourth report cannot walk a researcher toward "
                     "that count in one sitting"
                     % (len(items), cap, block.get("context_quote") or "",
                        block.get("context_status") or "context")),
        )
        return result
    result["message"] = ("%d report(s), each with its own validation attestation, which is within "
                         "the cap of %d" % (len(items), cap))
    return result


def brief_verdict(profile: Optional[Dict[str, Any]],
                  config: Optional[Dict[str, Any]] = None) -> Optional[Dict[str, Any]]:
    """What the program's own brief says about automation, which outranks the platform.

    A brief that forbids automated tools refuses the run: the Standard Disclosure
    Terms say the brief supersedes them, so the platform's conditional permission
    does not survive a brief that says no.
    """
    config = config or load()
    if not profile:
        return None
    block = profile.get("bugcrowd") or {}
    if block.get("automation_forbidden_by_brief") is not True:
        return None
    return {
        "status": BLOCKED,
        "reason": REASON_BRIEF_FORBIDS,
        "message": ("This engagement's brief forbids automated tools in its own words (%s). "
                    "Bugcrowd's terms say the program brief supersedes them, so the platform's "
                    "conditional permission does not apply: \"%s\""
                    % (", ".join(repr(item) for item in block.get("automation_phrases") or []),
                       quote("brief_supersedes", config) or "")),
        "quote": quote("brief_supersedes", config),
        "source": source_url("brief_supersedes", config),
    }


def stop_conditions(config: Optional[Dict[str, Any]] = None,
                    profile: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """The automation sentence as something a runner can enforce.

    Two numbers and a trigger, not a promise: a per-host rate (the brief's if it
    states one, this repository's otherwise, and the run says which), and the
    signals that end the run. The signals are what the runner already measures,
    so the obligation does not depend on someone noticing.
    """
    config = config or load()
    runtime = config.get("runtime") or {}
    block = profile.get("bugcrowd") if isinstance((profile or {}).get("bugcrowd"), dict) else {}
    brief_rate = (block or {}).get("brief_rate_per_second")
    default_rate = int((runtime.get("rate") or {}).get("per_host_per_minute") or 4)
    if isinstance(brief_rate, (int, float)) and brief_rate > 0:
        per_minute = max(1, int(round(float(brief_rate) * 60)))
        source = "brief"
        quote_text = (block or {}).get("brief_rate_quote")
    else:
        per_minute = default_rate
        source = "repository_default"
        quote_text = None
    return {
        "rate": {
            "per_host_per_minute": per_minute,
            "source": source,
            "quote": quote_text,
            "note": ((runtime.get("rate") or {}).get("detail")),
        },
        "stop_conditions": list(runtime.get("stop_conditions") or []),
        "quote": quote("automation", config),
        "source_url": source_url("automation", config),
        "honesty": runtime.get("honesty"),
    }


def record_for_run(verdict_result: Dict[str, Any]) -> Dict[str, Any]:
    """The block the run record keeps: the answers, the outcome, and the source."""
    return {
        "status": verdict_result.get("status"),
        "reason": verdict_result.get("reason"),
        "answers": dict(verdict_result.get("answers") or {}),
        "human_reviewed": verdict_result.get("human_reviewed"),
        "ai_used": verdict_result.get("ai_used"),
        "confidentiality_kept": verdict_result.get("confidentiality_kept"),
        "source": verdict_result.get("source"),
        "quotes": [item.get("id") for item in verdict_result.get("quotes") or []],
    }


def summary(result: Dict[str, Any]) -> str:
    """One sentence for a panel or a record."""
    if result.get("status") == ALLOWED:
        if result.get("ai_used") is True:
            return ("The report is attested as reviewed by the researcher, and the GenAI use is "
                    "attested as having kept program information out of the tool.")
        return "The report is attested as reviewed by the researcher, and no GenAI use is declared."
    return str(result.get("message") or "The platform's questions are not answered.")
