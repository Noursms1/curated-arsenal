# -*- coding: utf-8 -*-
"""Find credentials in files, and say how sure we are without ever using them.

Three parts, and the order matters:

1. **Shape.** A known prefix and length is a strong signal: `AKIA...` for AWS,
   `ghp_...` for GitHub, `xox?-` for Slack, `sk_live_...` for Stripe, a PEM
   private-key header, a three-part JWT.
2. **Entropy.** What has no known shape gets a Shannon-entropy score over the
   candidate value, so a random-looking assignment is reported with its score
   rather than dropped.
3. **Validation.** Whether a key is live is established with one harmless
   identity request - a GET that asks the provider "who is this", never an action
   that could spend, modify or escalate. Anything else is `not_validated` with the
   reason, which is a recorded state and not a negative.

A hit records the file, the line, the shape, the entropy, the validation state and
the pair (request and response) when validation ran. The value is redacted in
everything this module returns: a report that carries the secret is a second
leak.
"""
from __future__ import annotations

import hashlib
import math
import os
import re
from typing import Any, Dict, Iterable, List, Optional

# Known shapes. Each is (name, pattern, what it is). The patterns are anchored on
# the provider's own prefix, so a match is a real shape rather than a guess.
SHAPES = (
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"), "AWS access key id"),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GitHub token"),
    ("slack_token", re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    ("stripe_live", re.compile(r"\bsk_live_[A-Za-z0-9]{20,}\b"), "Stripe live secret key"),
    ("stripe_test", re.compile(r"\bsk_test_[A-Za-z0-9]{20,}\b"), "Stripe test secret key"),
    ("google_api_key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "Google API key"),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"), "JWT"),
    ("private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"), "private key"),
)

# An assignment whose value has no known shape: name = value, where the name says
# it is a secret and the value is long enough to be one.
ASSIGNMENT = re.compile(
    r"(?i)\b([A-Za-z0-9_]*(?:secret|token|password|passwd|api[_-]?key|apikey|access[_-]?key"
    r"|private[_-]?key|client[_-]?secret)[A-Za-z0-9_]*)[\"']?\s*[:=]\s*[\"']?([^\s\"',;]{12,})[\"']?")

ENTROPY_THRESHOLD = 3.5
MIN_ASSIGNMENT_ENTROPY = 3.0


def shannon_entropy(value: str) -> float:
    """Bits per character. A dictionary word scores low; a random key scores high."""
    if not value:
        return 0.0
    counts: Dict[str, int] = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    total = len(value)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def redact(value: str) -> str:
    """Enough to recognise the value in a report, never enough to use it."""
    if len(value) <= 8:
        return "*" * len(value)
    return "%s...%s (%d chars)" % (value[:4], value[-2:], len(value))


def fingerprint(value: str) -> str:
    """A stable name for a value, so a baseline can name a hit without holding it.

    Sixteen hex characters of SHA-256. Two runs over the same value agree, two
    different values do not, and the digest is not a way back to the credential: a
    baseline that carried the value would be a second copy of the secret, which is the
    leak this module exists to report rather than repeat.
    """
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:16]


def _line_of(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


# Characters that appear in code and cannot appear in a credential. A value carrying
# one of these is an expression, not a secret.
CODE_PUNCTUATION = set("()[]{}<>,;\"'`")

# Prefixes that start a call, a URL or a module path rather than a credential.
CODE_PREFIXES = ("http://", "https://", "self.", "os.", "str(", 'f"', "f'", "//", "~/", "./")


def _looks_like_a_value(value: str) -> bool:
    """Whether this is plausibly a credential rather than a piece of code.

    The rule used to be a ratio: at most one character in ten outside a set of
    letters, digits and a few symbols. That rejected the values a person actually
    chooses - a password a third symbols long is ordinary - so the scan skipped the
    passwords it exists to find, and the secrets control failed one run in four
    because its planted value sometimes looked like one. What separates a credential
    from code is not how many symbols it has, it is whether they are the symbols code
    is built from: brackets, quotes, commas, semicolons. Those still reject
    `token_url = url_for("x")` and `token=r}=e`, and the entropy floor still rejects
    a bare word.
    """
    if any(ch in CODE_PUNCTUATION for ch in value):
        return False
    if value.startswith(CODE_PREFIXES):
        return False
    has_letter = any(ch.isalpha() for ch in value)
    has_other = any(ch.isdigit() or not ch.isalnum() for ch in value)
    return has_letter and has_other


def scan_text(text: str, *, path: str = "<memory>",
              fingerprints: bool = False) -> List[Dict[str, Any]]:
    """Every credential-shaped value in this text, with its score and its place.

    `fingerprints` adds a digest of the value to each hit. A baseline needs it to name
    the same hit across two runs, because the value itself is redacted here and a line
    number moves; it is off by default so a caller that prints a hit is unchanged.
    """
    hits: List[Dict[str, Any]] = []
    seen = set()
    for name, pattern, description in SHAPES:
        for match in pattern.finditer(text):
            value = match.group(0)
            if (name, match.start()) in seen:
                continue
            seen.add((name, match.start()))
            hit = {
                "path": path,
                "line": _line_of(text, match.start()),
                "shape": name,
                "what": description,
                "entropy": round(shannon_entropy(value), 2),
                "value_redacted": redact(value),
                "validation": "not_validated",
                "reason": "validation is per provider and was not attempted",
            }
            if fingerprints:
                hit["fingerprint"] = fingerprint(value)
            hits.append(hit)
    for match in ASSIGNMENT.finditer(text):
        name, value = match.group(1), match.group(2)
        if any(h["value_redacted"] == redact(value) for h in hits):
            continue
        if not _looks_like_a_value(value):
            # A variable name that happens to say "token", assigned to a call or a
            # literal of code, is not a credential. Without this the scan reports
            # `token_url = url_for(...)` as a secret, and a report full of those is
            # a report nobody reads.
            continue
        score = shannon_entropy(value)
        if score < MIN_ASSIGNMENT_ENTROPY:
            continue
        hit = {
            "path": path,
            "line": _line_of(text, match.start()),
            "shape": "assignment:%s" % name.lower(),
            "what": "a value assigned to a name that says it is a secret",
            "entropy": round(score, 2),
            "value_redacted": redact(value),
            "validation": "not_validated",
            "reason": "no provider shape, so there is no harmless identity check to make",
        }
        if fingerprints:
            hit["fingerprint"] = fingerprint(value)
        hits.append(hit)
    return hits


# A file larger than this is not read: a scan that stops somewhere has to say where,
# and the gate that uses this counts what it skipped rather than calling the rest clean.
MAX_BYTES = 2 * 1024 * 1024


def scan_paths(paths: Iterable[str], *, skip_dirs=(".git", "__pycache__", "node_modules"),
               fingerprints: bool = False) -> List[Dict[str, Any]]:
    """Scan files or directories, text only, with a size cap per file."""
    hits: List[Dict[str, Any]] = []
    for path in paths:
        if os.path.isdir(path):
            for dirpath, dirnames, filenames in os.walk(path):
                dirnames[:] = [d for d in dirnames if d not in skip_dirs]
                for name in filenames:
                    hits.extend(_scan_file(os.path.join(dirpath, name),
                                           fingerprints=fingerprints))
        else:
            hits.extend(_scan_file(path, fingerprints=fingerprints))
    return hits


def _scan_file(path: str, cap: int = MAX_BYTES,
               fingerprints: bool = False) -> List[Dict[str, Any]]:
    try:
        if os.path.getsize(path) > cap:
            return []
        with open(path, "rb") as handle:
            raw = handle.read(cap)
    except OSError:
        return []
    if b"\x00" in raw[:1024]:
        return []  # binary
    return scan_text(raw.decode("utf-8", "replace"), path=path, fingerprints=fingerprints)
