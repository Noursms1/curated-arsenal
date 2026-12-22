# -*- coding: utf-8 -*-
"""Intigriti's code of conduct as a gate, and the record it leaves behind.

HackerOne's rules are read as a prohibition: a program that forbids automated
tools refuses the run, and the refusal is mechanical. Intigriti's are not that
shape. Its code of conduct permits and encourages AI, and then requires three
things of a submission that used it:

  * the finding is based on something the researcher directly discovered, tested
    and understood;
  * the report is accurate, and carries no invented endpoint, no placeholder and
    no reference to a feature the target does not have;
  * the use of AI is disclosed: when and how it was used.

The consequence is not a ban, it is a decision: "failure to comply ... will
result in warnings or sanctions. Every individual case will be carefully reviewed
by our community board of experts". A gate that answered "allowed" for everyone
would be as wrong as one that refused everyone, because the answer is not in the
program's fields. It is in the researcher's own account of the work.

So this module does two things, and neither of them answers for the researcher:

  * it asks the questions the code of conduct asks, before a run starts;
  * it carries the answers into the run record, so a report composed later can
    say what the researcher attested to at the time, in their own words.

What it refuses is only what the code of conduct makes impossible: an answer
that says the finding was not directly discovered, or not tested, or not
understood; and a run that used AI with nothing said about how. An unanswered
attestation is a refusal too, and for the same reason the pipeline refuses a
program whose policy could not be read: silence is not an answer.

The questions, the quotes and the source they came from live in
`config/intigriti.json`, so the tools that run as separate processes read the
same text this module does. `tests/test_intigriti_conduct.py` fails when the two
disagree.
"""
from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional, Tuple

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(BASE_DIR, "config", "intigriti.json")

ALLOWED = "allowed"
BLOCKED = "blocked"

# The vocabulary a refusal carries. Each one names what is missing rather than
# what the caller did wrong, so a panel can say which question to answer.
REASON_REQUIRED = "intigriti_attestation_required"
REASON_UNREADABLE = "intigriti_attestation_unreadable"
REASON_NOT_PERSONAL = "intigriti_finding_not_personal"
REASON_DISCLOSURE = "intigriti_ai_disclosure_required"

_CACHE: Dict[str, Any] = {}


def load(path: Optional[str] = None) -> Dict[str, Any]:
    """The Intigriti facts, read once per process."""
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
    """The code of conduct's own words for one requirement."""
    item = ai_bullets(config).get(quote_id)
    return str(item.get("text")) if item else None


def source_url(config: Optional[Dict[str, Any]] = None) -> str:
    block = (config or load()).get("code_of_conduct") or {}
    source = (config or load()).get("sources") or {}
    return str(((source.get(str(block.get("source"))) or {}).get("url")) or "")


def is_intigriti(profile: Optional[Dict[str, Any]]) -> bool:
    """Whether this program profile came from Intigriti.

    The profile carries an `intigriti` block only when the record was read from
    the researcher API. A HackerOne profile with an Intigriti counterpart carries
    it too, and that is deliberate: the run is on a program whose Intigriti rules
    are the ones being followed, so the code of conduct applies.
    """
    if not profile:
        return False
    if profile.get("intigriti"):
        return True
    source = profile.get("source") or {}
    return str(source.get("retrieved_via") or "") == "intigriti_researcher_api"


def _as_answer(value: Any) -> Optional[bool]:
    """A boolean answer, or None when the caller wrote something else.

    "yes", 1 and "true" are refused on purpose: an answer the code of conduct is
    read against has to be an answer the caller can be held to, and a word that
    happens to look like one is not.
    """
    return value if isinstance(value, bool) else None


def normalise(raw: Optional[Dict[str, Any]]) -> Tuple[Dict[str, Any], List[str]]:
    """The attestation as the questions ask it, and every field that was not an answer."""
    answers: Dict[str, Any] = {}
    problems: List[str] = []
    payload = raw if isinstance(raw, dict) else {}
    for question in questions():
        key = str(question.get("id"))
        kind = str(question.get("type") or "boolean")
        if key not in payload:
            continue
        value = payload.get(key)
        if kind == "boolean":
            answer = _as_answer(value)
            if answer is None:
                problems.append("%s was not a boolean (%r)" % (key, value))
                continue
            answers[key] = answer
        else:
            if not isinstance(value, str):
                problems.append("%s was not text (%r)" % (key, type(value).__name__))
                continue
            answers[key] = value.strip()
    return answers, problems


def verdict(attestation: Optional[Dict[str, Any]],
            config: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Whether the code of conduct allows this run, and the record that says why.

    `attestation` is the caller's own answers, the shape `normalise` returns. A
    missing attestation is a refusal; it is not read as "no AI was used", because
    the researcher is the only one who knows that.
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
        "disclosure": answers.get("ai_disclosure") or None,
        "quotes": [],
        "source": source_url(config),
        "sanctions": ((config.get("code_of_conduct") or {}).get("sanctions") or {}).get("consequence"),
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
            "This is an Intigriti program, and its code of conduct asks the researcher to "
            "personally identify and verify the finding and to disclose any use of AI before "
            "the work is submitted. Nothing was attested for this run, so it has not started: "
            "\"%s\"" % (quote("personal_verification", config) or ""),
            ["personal_verification", "disclosure"],
        )
    if problems:
        return block(
            REASON_UNREADABLE,
            "The attestation for this run could not be read: %s. An answer has to be a real "
            "answer (true or false for the questions that ask one), because the code of "
            "conduct is read against it." % "; ".join(problems),
            ["personal_verification"],
        )

    required = [item for item in questions(config) if item.get("must_be") is True]
    missing = [str(item.get("id")) for item in required if answers.get(str(item.get("id"))) is not True]
    if missing:
        asked = {str(item.get("id")): str(item.get("question")) for item in required}
        return block(
            REASON_NOT_PERSONAL,
            "This run cannot go ahead as attested. The code of conduct requires that a finding "
            "be based on an issue the researcher directly discovered, tested and understood, "
            "and the attestation says otherwise for: %s. \"%s\""
            % ("; ".join("%s (%s)" % (key, asked.get(key, "")) for key in missing),
               quote("personal_verification", config) or ""),
            ["personal_verification", "understanding"],
        )

    if answers.get("ai_used") is True:
        disclosure = str(answers.get("ai_disclosure") or "").strip()
        question = next((item for item in questions(config)
                         if str(item.get("id")) == "ai_disclosure"), {})
        minimum = int(question.get("min_chars") or 0)
        if len(disclosure) < minimum:
            return block(
                REASON_DISCLOSURE,
                "AI was used on this run, and Intigriti's code of conduct requires the "
                "submission to disclose when and how: \"%s\". The disclosure here is %d "
                "character(s), and the question asks for at least %d so it can say which "
                "steps the tool did and which the researcher did."
                % (quote("disclosure", config) or "", len(disclosure), minimum),
                ["disclosure"],
            )
        result["disclosure"] = disclosure

    result["quotes"] = [
        {"id": key, "text": value.get("text")}
        for key, value in ai_bullets(config).items()
        if value.get("gate") in ("blocking", "recorded")
    ]
    return result


def disclosure_sentence(record: Optional[Dict[str, Any]]) -> str:
    """The line a submission carries about AI, from the researcher's own answer.

    It is the researcher's words, not a template: the code of conduct asks when
    and how AI was used, and a generated sentence would be the report talking
    about itself instead of the person answering for it.
    """
    record = record or {}
    if record.get("status") != ALLOWED:
        return ""
    if record.get("ai_used") is True:
        text = str(record.get("disclosure") or "").strip()
        return "AI use: %s" % text if text else ""
    if record.get("ai_used") is False:
        return "AI use: none. The finding was discovered, tested and written up without an AI tool."
    return ""


def record_for_run(verdict_result: Dict[str, Any]) -> Dict[str, Any]:
    """The block the run record keeps: the answers, the outcome, and the source."""
    return {
        "status": verdict_result.get("status"),
        "reason": verdict_result.get("reason"),
        "answers": dict(verdict_result.get("answers") or {}),
        "disclosure": verdict_result.get("disclosure"),
        "source": verdict_result.get("source"),
        "quotes": [item.get("id") for item in verdict_result.get("quotes") or []],
    }


def summary(result: Dict[str, Any]) -> str:
    """One sentence for a panel or a record."""
    if result.get("status") == ALLOWED:
        used = result.get("ai_used")
        if used is True:
            return "The code of conduct's questions are answered and AI use is disclosed."
        if used is False:
            return "The code of conduct's questions are answered and no AI use is declared."
        return "The code of conduct's questions are answered."
    return str(result.get("message") or "The code of conduct's questions are not answered.")
