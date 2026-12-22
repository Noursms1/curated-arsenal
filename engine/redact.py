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


# --------------------------------------------------------------------------
# Documents: the evidence a customer sends, before a pack keeps it
# --------------------------------------------------------------------------
"""The argv rules above protect a durable record of a command line. A proof pack
keeps something else: the evidence a customer sends, which is prose written by a
scanner or a device, and it is full of the same secrets in shapes no argument
ever takes - a session cookie in a log line, an account address in a sync
message, a device serial beside a process id.

So the document rules are separate, and they carry one thing the argv rules do
not: a reason per removal. The pack has to show what was removed and why, not
only that redaction happened, and a log that says "redacted: true" is a claim
the reader cannot check. Each removal names the rule, the class of thing it was,
the line it was on, and why that class is removed rather than kept.

Two rules are deliberately not removals. An AWS access key id identifies the
account a claim is about and is not the secret half of the pair, so it is
*considered and kept*, with the reason recorded: a pack that redacts the subject
of the claim cannot be read, and a reader who sees what was considered and why
can disagree with the decision. `kept` entries are how that decision is visible.
"""

DOCUMENT_RULES = (
    {
        "id": "jwt",
        "class": "credential",
        "why": "a signed token that authenticates as whoever it was issued to",
        "pattern": re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\b"),
    },
    {
        "id": "bearer",
        "class": "credential",
        "why": "an authorisation header value, which is a working credential",
        "pattern": re.compile(r"(?i)\b(bearer|basic)\s+([A-Za-z0-9._\-+/=]{8,})"),
        "group": 2,
    },
    {
        "id": "session_cookie",
        "class": "session",
        "why": "a session identifier that is live for as long as the server keeps it",
        "pattern": re.compile(r"(?i)\b([A-Za-z0-9_\-]*(?:session|sess|sid|auth)[A-Za-z0-9_\-]*)=([^\s;&\"']{6,})"),
        "group": 2,
    },
    {
        "id": "assigned_secret",
        "class": "credential",
        "why": "a secret written beside the name that identifies it",
        "pattern": re.compile(r"(?i)\b(?:secret|password|passwd|api_?key|token)\s*[:=]\s*[\"']?([A-Za-z0-9._\-+/=]{12,})[\"']?"),
        "group": 1,
    },
    {
        "id": "email",
        "class": "personal_data",
        "why": "an address that identifies a person, and the account it belongs to",
        "pattern": re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
    },
    {
        "id": "device_serial",
        "class": "device_identifier",
        "why": "a serial that identifies one physical handset",
        "pattern": re.compile(r"(?i)\bserial[ :]+([A-Z0-9]{8,})"),
        "group": 1,
    },
    {
        "id": "internal_host",
        "class": "infrastructure",
        "why": "a host inside the customer's own network, which is not theirs to publish",
        # Case-sensitive on purpose: a host is lower case, and with re.I this
        # matched a Java component name ("internal.SyncService") and removed the
        # subject of a claim from the evidence.
        "pattern": re.compile(r"\b(?:[a-z0-9\-]+\.)*(?:[a-z0-9\-]*internal[a-z0-9\-]*|corp|lan|local|intranet)\.[a-z]{2,}\b"),
    },
)

# Matched, considered, and kept, with the reason the pack can be argued with.
DOCUMENT_KEPT = (
    {
        "id": "aws_access_key_id",
        "class": "account_identifier",
        "why": "an access key id names the account a claim is about and is not the secret "
               "half of the pair; removing it would remove the subject of the claim",
        "pattern": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{12,}\b"),
    },
)

_TOKEN_RE = re.compile(r"<redacted:[a-z_]+#\d+>")


def redact_document(text: Any, *, rules: Optional[Sequence[Dict[str, Any]]] = None,
                    keep_rules: Optional[Sequence[Dict[str, Any]]] = None,
                    keep_values: Optional[Sequence[str]] = None,
                    keep_why: Optional[str] = None) -> Dict[str, Any]:
    """Redact one evidence file and log every removal with its reason.

    Returns `{"text": str, "removals": [...], "kept": [...], "counts": {...}}`.
    The same value is replaced by the same token throughout the document, so a
    reader can follow one credential across lines without seeing it, and a value
    that appears twice is logged once per line it was removed from.

    Nothing in the result carries a removed value. `redact_document` never
    returns what it took out, which is why the caller records a hash of the file
    before and after instead of the difference.
    """
    body = "" if text is None else str(text)
    keep_values = [value for value in (keep_values or []) if value]
    rules = list(rules if rules is not None else DOCUMENT_RULES)
    keep_rules = list(keep_rules if keep_rules is not None else DOCUMENT_KEPT)

    tokens: Dict[tuple, str] = {}
    counters: Dict[str, int] = {}
    removals: List[Dict[str, Any]] = []
    kept: List[Dict[str, Any]] = []

    lines = body.split("\n")
    for number, line in enumerate(lines, start=1):
        for rule in rules:
            group = rule.get("group")

            def _replace(match, rule=rule, group=group, number=number):
                value = match.group(group) if group else match.group(0)
                if _TOKEN_RE.fullmatch(value or ""):
                    return match.group(0)
                if value in keep_values:
                    # The caller named this value as the subject of what it is
                    # studying. Removing it would remove the thing the pack is
                    # about, so the decision is recorded and the value stays.
                    kept.append({
                        "line": number,
                        "rule": "named_subject",
                        "class": "subject_value",
                        "why": keep_why or "a value the caller named as the subject",
                    })
                    return match.group(0)
                key = (rule["id"], value)
                if key not in tokens:
                    counters[rule["id"]] = counters.get(rule["id"], 0) + 1
                    tokens[key] = "<redacted:%s#%d>" % (rule["id"], counters[rule["id"]])
                removals.append({
                    "line": number,
                    "rule": rule["id"],
                    "class": rule["class"],
                    "why": rule["why"],
                    "replacement": tokens[key],
                })
                if group:
                    start, end = match.span(group)
                    whole_start = match.start(0)
                    return (match.group(0)[:start - whole_start] + tokens[key]
                            + match.group(0)[end - whole_start:])
                return tokens[key]

            line = rule["pattern"].sub(_replace, line)
        for rule in keep_rules:
            for match in rule["pattern"].finditer(line):
                kept.append({
                    "line": number,
                    "rule": rule["id"],
                    "class": rule["class"],
                    "why": rule["why"],
                })
        lines[number - 1] = line

    return {
        "text": "\n".join(lines),
        "removals": removals,
        "kept": kept,
        "counts": {rule["id"]: counters.get(rule["id"], 0) for rule in rules if counters.get(rule["id"])},
    }
