# -*- coding: utf-8 -*-
"""Redaction for argv, before an argument reaches a durable record.

A durable run record keeps the argument that decided whether the run stayed in
scope, and it must not keep the value of a secret that happened to be passed on
the same command line. A token, a session cookie, a password, a private key or a
URL with credentials in it can all arrive as an argument, and a substring filter
that removes the word "token" removes nothing that matters.

So this module works on shapes, not on words:

* the flag stays and its value goes (`--token=abc123` becomes `--token=<redacted>`);
* a URL keeps its scheme, host and path, and loses its userinfo and any
  query parameter whose name says it is a credential;
* a JWT, a bearer value, a known key prefix, or a long high-entropy bare token
  is replaced wherever it appears;
* an argument whose structure cannot be rewritten without guessing - a JSON
  object or array that carries a secret-named key - is refused, and the record
  says it could not be redacted instead of storing it raw.

The record always keeps the shape of the argument and the fact that it was
present. What it never keeps is the secret.
"""
from __future__ import annotations

import re
from typing import Any, Dict, Iterable, List, Optional, Sequence

REDACTED = "<redacted>"
NOT_REDACTABLE = "argument_not_redactable"

# Flag names whose value is a credential. Matched on the flag with dashes and
# underscores removed, so --api-key, --api_key and --apikey are one name.
SECRET_FLAGS = {
    "token", "key", "apikey", "secret", "clientsecret", "password", "passwd",
    "pwd", "pass", "auth", "authorization", "cookie", "cookies", "session",
    "sessionid", "sessiontoken", "bearer", "credential", "credentials",
    "privatekey", "signature", "sig", "hmac", "pat", "accesstoken",
    "refreshtoken", "idtoken", "jwt", "otp", "pin", "salt",
}

# Query parameter names that carry a credential.
SECRET_PARAMS = SECRET_FLAGS | {"code", "state", "ticket", "sso", "saml"}

# Values that are credentials by their own shape, wherever they appear.
KEY_PREFIX_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|gho_[A-Za-z0-9]{20,}"
    r"|github_pat_[A-Za-z0-9_]{20,}|xox[abpr]-[A-Za-z0-9\-]{10,}"
    r"|AKIA[0-9A-Z]{12,}|ASIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_\-]{30,})\b"
)
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b")
BEARER_RE = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._\-+/=]{8,}")
URL_USERINFO_RE = re.compile(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*)://[^/@\s]+@")
HEX_RE = re.compile(r"\b[0-9a-fA-F]{32,}\b")
# A bare token: long, and not a natural word, a path or a hash of something we
# were given on purpose. Kept deliberately narrow so a scope-relevant argument
# such as a hostname, a path or a package name survives.
BARE_TOKEN_RE = re.compile(r"\b(?=[A-Za-z0-9_\-+/=]*[0-9])(?=[A-Za-z0-9_\-+/=]*[A-Za-z])[A-Za-z0-9_\-+/=]{32,}\b")


class _Refusal(Exception):
    """An argument whose structure cannot be rewritten without guessing."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _flag_name(token: str) -> str:
    return re.sub(r"[^a-z0-9]", "", token.lstrip("-").lower())


def _looks_secret_flag(token: str) -> bool:
    if not token.startswith("-"):
        return False
    name = token.split("=", 1)[0]
    return _flag_name(name) in SECRET_FLAGS


def _redact_query(value: str) -> str:
    if "?" not in value:
        return value
    head, _, query = value.partition("?")
    fragment = ""
    if "#" in query:
        query, _, fragment = query.partition("#")
        fragment = "#" + fragment
    parts: List[str] = []
    for pair in query.split("&"):
        if not pair:
            continue
        name, sep, _ = pair.partition("=")
        if sep and _flag_name(name) in SECRET_PARAMS:
            parts.append("%s=%s" % (name, REDACTED))
        else:
            parts.append(pair)
    return head + "?" + "&".join(parts) + fragment


def _check_structure(argument: str) -> None:
    """Refuse a structure we would have to parse and rebuild to redact safely."""
    stripped = argument.strip()
    if stripped[:1] in ("{", "[") and stripped[-1:] in ("}", "]"):
        for name in SECRET_FLAGS:
            if re.search(r'"[^"]*%s[^"]*"\s*:' % name, stripped, re.I):
                raise _Refusal(NOT_REDACTABLE)


def _redact_one(argument: str) -> str:
    _check_structure(argument)
    out = argument
    out = URL_USERINFO_RE.sub(lambda m: "%s://%s@" % (m.group("scheme"), REDACTED), out)
    out = KEY_PREFIX_RE.sub(REDACTED, out)
    out = JWT_RE.sub(REDACTED, out)
    out = BEARER_RE.sub(lambda m: "%s %s" % (m.group(1), REDACTED), out)
    out = _redact_query(out)
    out = HEX_RE.sub(REDACTED, out)
    out = BARE_TOKEN_RE.sub(REDACTED, out)
    return out


def redact_argv(argv: Optional[Sequence[Any]]) -> Dict[str, Any]:
    """The argv a record may keep, or why it cannot be kept at all.

    Returns `{"argv": [...], "redacted": n, "reason": None}` when every argument
    could be handled, and `{"argv": None, "redacted": 0, "reason": <code>}` when
    one could not: a record that cannot be redacted safely says so rather than
    storing the argument raw.
    """
    if argv is None:
        return {"argv": None, "redacted": 0, "reason": "no_argv_recorded"}
    if isinstance(argv, (str, bytes)) or not isinstance(argv, Iterable):
        return {"argv": None, "redacted": 0, "reason": NOT_REDACTABLE}
    kept: List[str] = []
    redacted = 0
    items = [str(item) for item in argv]
    previous_was_secret_flag = False
    for index, item in enumerate(items):
        try:
            if previous_was_secret_flag and not item.startswith("-"):
                kept.append(REDACTED)
                redacted += 1
                previous_was_secret_flag = False
                continue
            if _looks_secret_flag(item):
                if "=" in item:
                    name, _, _value = item.partition("=")
                    kept.append("%s=%s" % (name, REDACTED))
                    redacted += 1
                    previous_was_secret_flag = False
                else:
                    kept.append(item)
                    previous_was_secret_flag = True
                continue
            previous_was_secret_flag = False
            clean = _redact_one(item)
            if clean != item:
                redacted += 1
            kept.append(clean)
        except _Refusal as refusal:
            return {"argv": None, "redacted": 0, "reason": refusal.reason,
                    "at_index": index}
    return {"argv": kept, "redacted": redacted, "reason": None}
