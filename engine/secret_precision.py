# -*- coding: utf-8 -*-
"""Decide whether a flagged line is a credential or just a word that means one.

Blackbox's SEC-SECRET detector flagged 1,792 lines in `discourse/discourse` and the
five opened by hand were all false: a comment explaining a variable name, a regex for
a key's shape, a Redis key *named* SECRET_TOKEN, a block parameter called `token`. A
detector that reports a word instead of a value is worse than one that stays quiet,
because the first person who tries it stops reading.

This module is the precision half. It does not look for more secrets; it refuses the
ones that are not secrets, and it says why for each refusal so a human can disagree
with a specific reason rather than with a number.

The rules, in order:

1. **A provider shape wins.** `AKIA...`, `ghp_...`, `sk_live_...`, a PEM header, a
   three-part JWT - accepted on sight, because the prefix is the evidence.
2. **A comment is not code.**
3. **A regex is a pattern, not a value.**
4. **A parameter is not a value** - `|token:|`, `def f(token)`, a keyword argument.
5. **An assignment needs a credential-shaped right-hand side**: sixteen characters or
   more, entropy at or above three bits per character, no spaces, and not a call, an
   interpolation, an environment read, a symbol, a constant path, an index, a
   snake_case identifier or a sentence in another language.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Optional

from engine.secrets import SHAPES, shannon_entropy

MIN_LENGTH = 16
MIN_ENTROPY = 3.0

ASSIGNMENT = re.compile(
    r"""["']?(?P<name>[A-Za-z_][A-Za-z0-9_]*)["']?\s*(?:=|:)\s*"""
    r"""(?P<value>"[^"\n]*"|'[^'\n]*'|[^\s,;]+)""")
REGEX_LITERAL = re.compile(r"(?<![\w/])/(?:\\.|[^/\n]){2,}/")
PARAM = re.compile(r"\|[^|\n]*\b%s\b[^|\n]*\||def\s+\w+\s*\([^)\n]*\b%s\b")


def _provider_shape(line: str) -> Optional[str]:
    for name, pattern, _what in SHAPES:
        if pattern.search(line):
            return name
    return None


def _strip_quotes(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        return value[1:-1]
    return value


def judge(line: str) -> Dict[str, Any]:
    """Accept or refuse one flagged line, with the reason either way."""
    shape = _provider_shape(line)
    if shape:
        if shape == "private_key" and not ASSIGNMENT.search(line):
            return {"verdict": "refuse",
                    "reason": "the PEM header sits in prose, not in a value"}
        return {"verdict": "accept", "reason": "provider shape: %s" % shape}

    match = ASSIGNMENT.search(line)
    if not match:
        return {"verdict": "refuse", "reason": "no assignment on the line"}

    name, raw = match.group("name"), match.group("value")
    value = _strip_quotes(raw)

    before = line[: match.start()]
    hash_at = before.rfind("#")
    if hash_at != -1 and hash_at > max(before.rfind('"'), before.rfind("'")):
        return {"verdict": "refuse", "reason": "the match sits in a comment"}
    value_at = match.start("value")
    for regex in REGEX_LITERAL.finditer(line):
        if regex.start() <= value_at <= regex.end():
            return {"verdict": "refuse", "reason": "the match sits in a regex literal"}
    if PARAM.search(line):
        return {"verdict": "refuse", "reason": "the name is a parameter, not a value"}

    lowered = value.lower()
    for prefix in ("rails.application.secrets", "env[", "process.env", "settings.",
                   "site_setting", "creds.", "credentials."):
        if lowered.startswith(prefix):
            return {"verdict": "refuse", "reason": "the value is a reference, not a literal"}
    if "#{" in value or "${" in value:
        return {"verdict": "refuse", "reason": "the value is an interpolation"}
    if "(" in value or ")" in value or " " in value or value.startswith(":"):
        return {"verdict": "refuse", "reason": "the value is a call, an expression or a symbol"}
    # Ruby calls without parentheses and constant references look like values to a regex.
    if not value.isascii():
        return {"verdict": "refuse", "reason": "the value is not ASCII, so it is text, not a key"}
    if value.endswith(("!", "?", ":")) or not any(ch.isdigit() for ch in value):
        return {"verdict": "refuse", "reason": "the value has no digits or is a method name"}
    if "[" in value or "%" in value or "||" in value or value.startswith("@"):
        return {"verdict": "refuse", "reason": "the value is an index, a symbol list or an expression"}
    if "." in value or "::" in value:
        return {"verdict": "refuse", "reason": "the value is a method call or a constant path"}
    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", value) and shannon_entropy(value) < 4.5:
        return {"verdict": "refuse",
                "reason": "the value is an identifier (a constant or a name), not a credential"}
    if re.fullmatch(r"[a-z0-9]+(?:[_-][a-z0-9]+)+", value):
        return {"verdict": "refuse", "reason": "the value is a snake_case identifier, not a key"}
    if value.startswith("/") and value.endswith("/"):
        return {"verdict": "refuse", "reason": "the value is a regex literal, not a secret"}
    if len(value) < MIN_LENGTH:
        return {"verdict": "refuse", "reason": "shorter than %d characters" % MIN_LENGTH}
    score = shannon_entropy(value)
    if score < MIN_ENTROPY:
        return {"verdict": "refuse",
                "reason": "entropy %.2f below %.1f bits per character" % (score, MIN_ENTROPY)}
    return {"verdict": "accept",
            "reason": "assigned literal, %d characters, entropy %.2f" % (len(value), score)}


def filter_lines(lines) -> Dict[str, Any]:
    """Run `judge` over flagged lines and report both sides of the split."""
    accepted, refused = [], []
    for line in lines:
        verdict = judge(line)
        (accepted if verdict["verdict"] == "accept" else refused).append((line, verdict["reason"]))
    return {"accepted": accepted, "refused": refused, "before": len(lines),
            "after": len(accepted)}
