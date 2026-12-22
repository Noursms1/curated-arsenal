# -*- coding: utf-8 -*-
"""Pilot requests: the one public way in, and it carries no files.

Stage one of the door is a request, not a submission. A prospect describes the case - who
they are, which build, which kind of claim, which evidence they already have, on what basis
they are authorised, and when they need an answer - and the page records it. It accepts no
APK, no policy document and no evidence.

That is a security decision, not a simplification. An unauthenticated visitor's APK, logs
that may carry live tokens or somebody's personal data, and containers that can be built to
hurt a parser are not a form: they need an allowlist, quarantine, private storage under
generated names and a size and count discipline. That is a project, and it is not what a
pilot needs. Files change hands later, between two people, and the receipt for that transfer
is `engine.receipt`.

The authorisation basis is recorded as `client_attested`, never as established. The customer
says what their right to hand the files over rests on; nobody has checked it at this point,
and a record that says otherwise would be the first untrue thing in the case.
"""
from __future__ import annotations

import datetime
import re
import secrets
import time
from typing import Any, Dict, List, Optional

from . import access

BOOK_VERSION = 1
MAX_REQUESTS = 500
DEFAULT_BOOK_PATH_SUFFIX = ".pilot.json"

MAX_NAME = 120
MAX_COMPANY = 160
MAX_EMAIL = 254
MAX_DETAIL = 500
MAX_NOTE = 2000
MAX_DAYS_AHEAD = 365

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
_SPACES = re.compile(r"\s+")

# What kind of claim the case is about. One answer, from this list, so the record says
# something a person can act on rather than a paragraph to interpret.
CLAIM_TYPES = (
    ("exported_component", "An exported component another app can reach"),
    ("deeplink", "A deep link that reaches a screen or a handler it should not"),
    ("ipc_provider", "A content provider, service or broadcast another app can query"),
    ("storage", "Data the app stores or caches on the device that should not be readable"),
    ("network", "Traffic the app sends or accepts that should not be trusted"),
    ("other", "Something else, described in the note"),
)

# What the customer already has. `none_yet` is a real answer: a case with no evidence is a
# case whose verdict will be cannot_determine, and it is better to say so at the door than
# to discover it after the pack is written.
EVIDENCE_KINDS = (
    ("logcat", "A device log (logcat) showing what happened"),
    ("screenshots", "Screenshots of the result"),
    ("report_draft", "A report or notes you have written"),
    ("capture", "A capture: the intent, the request and response, the traffic"),
    ("static_notes", "Notes from reading the build itself"),
    ("none_yet", "Nothing yet"),
)

# What the right to hand the files over rests on. The value is the customer's claim; the
# record always tags it `client_attested`, because nothing here checks it.
AUTHORISATION_BASES = (
    ("owner", "I own the app"),
    ("client", "A client authorised me in writing"),
    ("program", "The app is in a program whose policy allows this work"),
    ("other", "Something else, described below"),
)

CLAIM_LABELS = dict(CLAIM_TYPES)
EVIDENCE_LABELS = dict(EVIDENCE_KINDS)
BASIS_LABELS = dict(AUTHORISATION_BASES)

CLIENT_ATTESTED = "client_attested"

NEXT_SENTENCE = (
    "A person reads this and answers with what a pack would cover for this build. No file "
    "is wanted yet: the build, the policy document and the evidence are handed over only "
    "after the case is accepted, the terms are agreed, and the right to hand them over is "
    "confirmed in writing."
)


class PilotError(Exception):
    """A refusal that names the field it is about, so the page can point at it."""

    def __init__(self, field: str, message: str, http_status: int = 400):
        super().__init__(message)
        self.field = field
        self.message = message
        self.http_status = http_status


# ---------------------------------------------------------------- fields
def _clean(value: Any, limit: int) -> str:
    if value is None:
        return ""
    return _SPACES.sub(" ", str(value)).strip()[:limit]


def _choice(value: Any, options, field: str, label: str) -> str:
    cleaned = str(value or "").strip()
    if cleaned not in dict(options):
        raise PilotError(field, "Choose one of the %s options." % label)
    return cleaned


def _needed_by(value: Any, today: Optional[datetime.date] = None) -> str:
    cleaned = str(value or "").strip()
    if not cleaned:
        raise PilotError("needed_by", "Say when you need the answer, so the queue can be "
                                      "ordered by something other than arrival.")
    try:
        wanted = datetime.datetime.strptime(cleaned, "%Y-%m-%d").date()
    except ValueError:
        raise PilotError("needed_by", "Give the date as YYYY-MM-DD.")
    start = today or datetime.datetime.utcnow().date()
    if wanted < start:
        raise PilotError("needed_by", "That date has passed. Give the date you need the "
                                      "answer by.")
    if wanted > start + datetime.timedelta(days=MAX_DAYS_AHEAD):
        raise PilotError("needed_by", "That is more than a year away. Give the date you need "
                                      "the answer by, or leave it and say so in the note.")
    return wanted.isoformat()


def normalise(payload: Dict[str, Any],
              today: Optional[datetime.date] = None) -> Dict[str, Any]:
    """The request as the record holds it, or a refusal that names the field."""
    name = _clean(payload.get("name"), MAX_NAME)
    if len(name) < 2:
        raise PilotError("name", "Tell us who is asking.")
    company = _clean(payload.get("company"), MAX_COMPANY)
    if len(company) < 2:
        raise PilotError("company", "Tell us the company or practice you are asking for.")
    email = _clean(payload.get("email"), MAX_EMAIL)
    if not EMAIL_RE.match(email):
        raise PilotError("email", "That email address does not look like one. It is how the "
                                  "answer reaches you, so it has to work.")
    package_name = _clean(payload.get("package_name"), 255)
    if not PACKAGE_RE.match(package_name):
        raise PilotError("package_name", "That is not an Android package name. It looks like "
                                         "com.example.app.")

    claim_type = _choice(payload.get("claim_type"), CLAIM_TYPES, "claim_type", "claim")
    basis = _choice(payload.get("authorisation_basis"), AUTHORISATION_BASES,
                    "authorisation_basis", "authorisation")

    kinds = payload.get("evidence_kinds") or []
    if isinstance(kinds, str):
        kinds = [kinds]
    chosen: List[str] = []
    for kind in kinds:
        cleaned = str(kind or "").strip()
        if not cleaned:
            continue
        if cleaned not in EVIDENCE_LABELS:
            raise PilotError("evidence_kinds", "One of the evidence options is not one this "
                                               "form offers.")
        if cleaned not in chosen:
            chosen.append(cleaned)
    if not chosen:
        raise PilotError("evidence_kinds", "Say which of these you already have. "
                                           "\"Nothing yet\" is an answer.")
    if "none_yet" in chosen and len(chosen) > 1:
        raise PilotError("evidence_kinds", "\"Nothing yet\" cannot be chosen with something "
                                           "you do have.")

    return {
        "requester": {"name": name, "company": company, "email": email},
        "package_name": package_name,
        "claim_type": claim_type,
        "claim_label": CLAIM_LABELS[claim_type],
        "evidence_kinds": chosen,
        "evidence_labels": [EVIDENCE_LABELS[kind] for kind in chosen],
        "authorisation": {
            "basis": CLIENT_ATTESTED,
            "claimed": basis,
            "claimed_label": BASIS_LABELS[basis],
            "detail": _clean(payload.get("authorisation_detail"), MAX_DETAIL),
            "checked": False,
        },
        "needed_by": _needed_by(payload.get("needed_by"), today),
        "note": _clean(payload.get("note"), MAX_NOTE),
    }


# ---------------------------------------------------------------- the book
def book_from_env():
    """The requests, in a document of their own beside the access state.

    Same store, same transport, different key: a pilot request is not a caller and cannot
    take the key store down with it if the document is ever unreadable.
    """
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(base.url, base.token, "%s:pilot" % base.prefix)
    return access.FileStateStore(base.path + DEFAULT_BOOK_PATH_SUFFIX)


def _load(store) -> List[Dict[str, Any]]:
    try:
        document = store.load_doc()
    except access.StateUnavailable as exc:
        raise PilotError("", "The pilot requests could not be read: %s" % exc, 503)
    if not document:
        return []
    requests = document.get("requests") if isinstance(document, dict) else None
    return [item for item in (requests or []) if isinstance(item, dict)]


def list_requests(store) -> List[Dict[str, Any]]:
    """Newest first, as the admin view reads them."""
    return sorted(_load(store), key=lambda item: item.get("submitted_at") or "", reverse=True)


def submit(payload: Dict[str, Any], store, *, address_hash: Optional[str] = None,
           now: Optional[float] = None) -> Dict[str, Any]:
    """Record a request. It issues nothing: no case, no pack, no access."""
    record = normalise(payload)
    moment = time.time() if now is None else now
    record.update({
        "case_id": "case_" + secrets.token_hex(6),
        "submitted_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment)),
        "status": "requested",
        "address_hash": address_hash,
        "next": NEXT_SENTENCE,
    })
    requests = _load(store)
    requests.append(record)
    try:
        store.save_doc({"version": BOOK_VERSION, "requests": requests[-MAX_REQUESTS:]})
    except access.StateUnavailable as exc:
        raise PilotError("", "The request could not be recorded, so it was not taken: %s" % exc,
                         503)
    return record


def render_answer(record: Dict[str, Any]) -> str:
    """The answer a person sends, as plain text: what was asked and what happens next."""
    requester = record.get("requester") or {}
    authorisation = record.get("authorisation") or {}
    lines = [
        "Pilot request %s" % record.get("case_id", ""),
        "",
        "Received %s" % record.get("submitted_at", ""),
        "From %s, %s <%s>" % (requester.get("name", ""), requester.get("company", ""),
                              requester.get("email", "")),
        "Build: %s" % record.get("package_name", ""),
        "Claim: %s" % record.get("claim_label", ""),
        "Evidence held: %s" % ", ".join(record.get("evidence_labels") or []),
        "Authorisation claimed: %s (recorded as %s, not checked)"
        % (authorisation.get("claimed_label", ""), authorisation.get("basis", CLIENT_ATTESTED)),
        "Needed by: %s" % record.get("needed_by", ""),
        "",
        record.get("next", NEXT_SENTENCE),
    ]
    if record.get("note"):
        lines += ["", "Their note:", record["note"]]
    return "\n".join(lines) + "\n"
