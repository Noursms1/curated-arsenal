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
) -> Dict[str, Any]:
    """Whether this class of tool may run under these rules.

    Returns status "allowed", "blocked" or "unknown". "unknown" means there was
    no rule text to check at all, which is not the same as a program with no
    restrictions and must never be reported as one.
    """
    rules = rules or load_rules()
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
