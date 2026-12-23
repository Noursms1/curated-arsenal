# -*- coding: utf-8 -*-
"""The word discipline applies to the app's own words, not to a quote.

Two words are banned from anything this product says about a target: "safe" and
"secure". A run examined one surface, in one class of check, at one time, and
neither word can be true of a target on that evidence.

The ban has to stop at the edge of a quotation. A program's policy may say
"secure" in its own sentence, and the program card quotes it verbatim; a
researcher's claim may use the word too. Refusing those would make the card
refuse to show the policy it exists to show, which is the app breaking itself to
keep a rule about itself.

So text is carried as segments, each one either the app's own words or a quote
with its source. Only the app's own words are checked, and a quote without a
source is refused - an unattributed quote is the app's words wearing someone
else's authority.
"""

from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional

GENERATED = "generated"
QUOTE = "quote"
KINDS = (GENERATED, QUOTE)

BANNED = ("safe", "secure")
_BANNED_RE = re.compile(r"(?i)\b(safe|secure)\b")


class UnattributedQuote(ValueError):
    """A quote with no source is the app's own sentence in disguise."""


def generated(text: str) -> Dict[str, Any]:
    return {"kind": GENERATED, "text": str(text or "")}


def quote(text: str, *, program: str, section: Optional[str] = None,
          source: Optional[str] = None) -> Dict[str, Any]:
    if not program and not source:
        raise UnattributedQuote("a quote names the program or the source it came from")
    return {"kind": QUOTE, "text": str(text or ""), "program": program,
            "section": section, "source": source}


def check(segments: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Every place the app's own words use a banned word, and every unattributed quote."""
    problems: List[Dict[str, Any]] = []
    for index, segment in enumerate(segments or []):
        kind = (segment or {}).get("kind")
        if kind not in KINDS:
            problems.append({"problem": "unknown_segment", "index": index})
            continue
        text = segment.get("text") or ""
        if kind == QUOTE:
            if not segment.get("program") and not segment.get("source"):
                problems.append({"problem": "unattributed_quote", "index": index,
                                 "sentence": "a quote carries the source it came from"})
            continue
        for match in _BANNED_RE.finditer(text):
            problems.append({
                "problem": "banned_word",
                "index": index,
                "word": match.group(1).lower(),
                "sentence": ('"%s" is not a word this app may use about a target: the run '
                             "examined one surface at one time" % match.group(1).lower()),
            })
    return problems


def refuses(segments: Iterable[Dict[str, Any]]) -> bool:
    return bool(check(segments))


def card(profile: Dict[str, Any]) -> List[Dict[str, Any]]:
    """A program card built from the profile's own quotes, which the ban must let through."""
    program = (profile or {}).get("handle") or (profile or {}).get("name") or "unknown"
    segments: List[Dict[str, Any]] = []
    for name in ("automation", "identification", "request_rate", "testing_window"):
        field = (profile or {}).get(name) or {}
        entries = field if isinstance(field, list) else [field]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            text = entry.get("quote")
            if text:
                segments.append(quote(text, program=program, section=entry.get("section")))
    for row in (profile or {}).get("ineligible") or []:
        if isinstance(row, dict) and row.get("quote"):
            segments.append(quote(row["quote"], program=program, section=row.get("section")))
    return segments
