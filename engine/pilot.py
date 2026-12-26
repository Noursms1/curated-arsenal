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
import json
import os
import re
import secrets
import threading
import time
from typing import Any, Dict, List, Optional

from . import access, class_library

def _iso(moment: Optional[float] = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() if moment is None else moment))


BOOK_VERSION = 1
MAX_REQUESTS = 500
DEFAULT_BOOK_PATH_SUFFIX = ".pilot.json"

MAX_CLAIM = 400
MIN_CLAIM = 12
MAX_NAME = 120
MAX_COMPANY = 160
MAX_EMAIL = 254
MAX_DETAIL = 500
MAX_NOTE = 2000
MAX_DAYS_AHEAD = 365

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
_SPACES = re.compile(r"\s+")

# One build covers up to three claims, which is what the price sells. A fourth is a quote.
MAX_CLAIMS = 3

# What a claim is about is computed from the sentence, not asked. The classes are the class
# library's own, so a derived answer names a class the pack already maps to a taxonomy, and a
# sentence no rule describes comes back `UNKNOWN` rather than being pushed into the nearest
# heading. Each rule is a word or phrase the class's own vocabulary uses, and the source
# recorded beside the value is the rule that fired.
#
# This is a derivation and the record says so: it is not a classification by a person, and a
# person may disagree with it. What it must never be is a guess presented as a fact, which is
# why nothing matches `UNKNOWN` instead of the closest class.
CLASS_RULES = (
    ("android_exposed_component", ("exported", "share activity", "shareactivity",
                                   "another app can start", "another app can reach",
                                   "starts the activity")),
    ("android_insecure_build", ("debuggable", "debug build", "cleartext",
                                "usescleartexttraffic", "allowbackup", "backup enabled")),
    ("android_dangerous_permission", ("dangerous permission", "requests a permission",
                                      "sms permission", "contacts permission",
                                      "location permission")),
    ("hardcoded_secret", ("hard-coded", "hardcoded", "api key in the build",
                          "secret in the build", "compiled into the build")),
    ("authorization_two_account", ("another account", "another user", "second account",
                                   "idor", "object reference", "read another")),
    ("open_redirect", ("open redirect", "redirects to", "location header")),
    ("cross_site_scripting", ("cross-site scripting", "xss", "script injection")),
    ("sql_injection", ("sql injection", "sqli")),
    ("server_side_request_forgery", ("server-side request forgery", "ssrf")),
    ("cors_misconfiguration", ("cors", "access-control-allow-origin")),
    ("exposed_file", (".env", ".git", "version control", "backup file")),
    ("subdomain_takeover", ("subdomain takeover", "dangling cname", "cname")),
    ("missing_security_header", ("security header", "content-security-policy", "hsts")),
    ("graphql_introspection_exposed", ("graphql", "introspection")),
)

UNKNOWN_CLASS = "UNKNOWN"

# One claim's status, and the request's status derived from them. A request is one unit: the
# count and the request-level state are what the admin row shows, and a disagreement between
# claims is shown inside the request rather than by splitting it into three rows.
CLAIM_STATUS_REQUESTED = "requested"
CLAIM_STATUSES = (CLAIM_STATUS_REQUESTED, "accepted", "rejected")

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


# ---------------------------------------------------------------- who is asking
# The same case, asked three ways. A person working alone is not a company, a team is not a
# procurement department, and a company buying on behalf of clients has questions the other
# two do not. The audience is part of the record and it comes from the route that served the
# form, never from a field a visitor can set: what a form asks is not a claim about who filled
# it in.
AUDIENCES = (
    ("individual", "Individual", "One person, working alone"),
    ("team", "Team", "A team inside one organisation"),
    ("company", "Company", "A company buying on behalf of its clients"),
)
AUDIENCE_LABELS = dict((value, label) for value, label, _line in AUDIENCES)
DEFAULT_AUDIENCE = "individual"

# The fields only one audience is asked. Every other field is the same on all three forms and
# in every record, so a request keeps one shape whatever door it came through. An answer to a
# field the serving form did not ask is not read: it is not evidence of anything.
#
# A team's own name is not in this table. Like an individual's practice name it names the
# requester rather than answering a question about the case, so `normalise` reads it directly
# and it lands in `requester.display_name`, which is what the answer and the pack print.
AUDIENCE_FIELDS = {
    "individual": ("reason",),
    "team": ("program",),
    "company": ("role", "billing", "builds"),
}

# What each form requires. His field sets, and nothing else on the two short forms: a person
# registers with a name, an email and what they want it for; a team with its own name, the
# program it is working and the email the answer goes to; a company fills the case form it
# already had.
# Everything not listed here is asked by no form and is not required of anybody.
AUDIENCE_REQUIRED = {
    "individual": ("name", "email", "reason"),
    "team": ("team", "program", "email"),
    "company": ("name", "email", "organisation", "builds", "package_name", "claims",
                "evidence_kinds", "authorisation_basis"),
}

MAX_REASON = 1000
MIN_REASON = 10
MAX_PROGRAM = 200
MAX_ROLE = 120
MAX_READERS = 300
MAX_APPROVER = 200
MAX_BILLING = 300

# How many builds a company is asking about. It is the one company answer that changes the
# price rather than the paperwork, so it is asked and never assumed: silence is not "one".
BUILDS = (
    ("one", "One build, up to three claims"),
    ("two_or_three", "Two or three builds"),
    ("more", "More than three builds"),
)
BUILDS_LABELS = dict(BUILDS)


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
    """The date the answer is needed by, or an empty string.

    Empty is a real answer: it means there is no fixed date, and the queue falls back to
    arrival order for that request. What it must not become is a date the system invented,
    because a made-up deadline is one the answer would be measured against.
    """
    cleaned = str(value or "").strip()
    if not cleaned:
        return ""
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


# ---------------------------------------------------------------- the claim, and its class
def classify(sentence: str) -> Dict[str, Any]:
    """The class a claim sentence names, derived from the library's own vocabulary.

    `value` is a class id from `engine.class_library`, or `UNKNOWN`. `source` names the rule
    that fired, so a reader can disagree with the derivation instead of having to trust it.
    """
    text = " " + _SPACES.sub(" ", str(sentence or "")).lower() + " "
    for class_id, words in CLASS_RULES:
        for word in words:
            if word in text:
                entry = class_library.by_id(class_id) or {}
                return {"value": class_id,
                        "label": entry.get("name") or class_id,
                        "basis": "derived",
                        "source": "class_library rule: %r" % word}
    return {"value": UNKNOWN_CLASS,
            "label": "Not determined",
            "basis": "derived",
            "source": "no class in the library matched the sentence"}


def _claims(payload: Dict[str, Any], required: bool = True) -> List[Dict[str, Any]]:
    """One to three claims, each with its own class and status.

    The shared context - the build, the evidence, the right to test, the date - is written
    once for the request, so a claim carries only what is its own: the sentence, the class
    derived from it, and its status.
    """
    raw = payload.get("claims")
    if raw is None:
        # The old shape, one sentence: a cached page or an old client still files a request.
        sentences = [payload.get("claim_sentence")]
    elif isinstance(raw, str):
        sentences = [raw]
    else:
        sentences = list(raw)
    cleaned: List[str] = []
    for item in sentences:
        sentence = _clean(item, MAX_CLAIM)
        if sentence:
            cleaned.append(sentence)
    if not cleaned:
        if not required:
            # A form that does not ask for the case records a request with no claim in it.
            # That is a registration, not a case, and the record says so by holding nothing.
            return []
        raise PilotError("claims", "Write the claim in one sentence. Without it there is "
                                   "nothing to judge the evidence against: the evidence and "
                                   "the right to test do not say what is being claimed.")
    if len(cleaned) > MAX_CLAIMS:
        raise PilotError("claims", "One build covers up to three claims, and a fourth is a "
                                   "quote. Send the first three here and say the rest in the "
                                   "note, and the answer will quote for them.")
    for sentence in cleaned:
        if len(sentence) < MIN_CLAIM:
            raise PilotError("claims", "Write each claim in one sentence. A claim shorter "
                                       "than %d characters does not say what is claimed."
                                       % MIN_CLAIM)
    return [{"sentence": sentence, "class": classify(sentence),
             "status": CLAIM_STATUS_REQUESTED} for sentence in cleaned]


def request_status(claims) -> str:
    """The request's state, derived from its claims: one unit, decided claim by claim."""
    states = [str((claim or {}).get("status") or CLAIM_STATUS_REQUESTED)
              for claim in (claims or [])]
    if not states:
        return CLAIM_STATUS_REQUESTED
    if all(state == CLAIM_STATUS_REQUESTED for state in states):
        return CLAIM_STATUS_REQUESTED
    if all(state == "accepted" for state in states):
        return "accepted"
    if all(state == "rejected" for state in states):
        return "rejected"
    return "partly_decided"


def claim_summary(record: Dict[str, Any]) -> str:
    """How the claims stand, in words: `3 claims · 2 accepted, 1 rejected`."""
    claims = record.get("claims") or []
    count = len(claims)
    if not count:
        return "no claims"
    word = "claim" if count == 1 else "claims"
    counts: Dict[str, int] = {}
    for claim in claims:
        state = str((claim or {}).get("status") or CLAIM_STATUS_REQUESTED)
        counts[state] = counts.get(state, 0) + 1
    if list(counts) == [CLAIM_STATUS_REQUESTED]:
        return "%d %s" % (count, word)
    parts = ["%d %s" % (counts[state], state) for state in CLAIM_STATUSES if counts.get(state)]
    return "%d %s \u00b7 %s" % (count, word, ", ".join(parts))


class BillingRefused(Exception):
    """An invoice was asked for a legal entity this record does not hold."""


def invoice_identity(record: Dict[str, Any]) -> Dict[str, str]:
    """The entity an invoice may name, or a refusal.

    A display name is what the pack prints. It is not a legal entity: a practice name is a
    person's trading name, a team name is a department, and an invoice that rendered either
    as the payer would be inventing a company. So the legal name is stored only when the
    requester actually gave one, and this refuses rather than falling back to whatever name
    is nearest.
    """
    billing = record.get("billing") or {}
    legal = str(billing.get("legal_name") or "").strip()
    if not legal:
        display = (record.get("requester") or {}).get("display_name") or ""
        raise BillingRefused(
            "This record holds no legal entity to invoice. Its display name is %r, and an "
            "invoice is not rendered from a display name: ask the customer which entity pays."
            % display)
    return {"legal_name": legal, "source": str(billing.get("source") or ""),
            "display_name": (record.get("requester") or {}).get("display_name") or ""}


def upgrade(record: Dict[str, Any]) -> Dict[str, Any]:
    """A stored request in the shape this build writes, whatever shape it was written in.

    The earlier shape held one claim in `claim_sentence` and a `company` on the requester.
    It converts to a list of one claim, a display name and an absent legal entity - the same
    shape every other record has, so nothing downstream has to ask which shape it holds.
    """
    if "claims" in record:
        return record
    upgraded = dict(record)
    sentence = upgraded.get("claim_sentence") or ""
    status = upgraded.get("status")
    upgraded["claims"] = [{"sentence": sentence, "class": classify(sentence),
                           "status": status if status in CLAIM_STATUSES
                           else CLAIM_STATUS_REQUESTED}]
    requester = dict(upgraded.get("requester") or {})
    if "display_name" not in requester:
        requester["display_name"] = requester.get("company") or ""
    upgraded["requester"] = requester
    upgraded.setdefault("billing", {"legal_name": "", "needed": False, "source": "absent"})
    return upgraded


def normalise(payload: Dict[str, Any],
              today: Optional[datetime.date] = None,
              audience: str = DEFAULT_AUDIENCE) -> Dict[str, Any]:
    """The request as the record holds it, or a refusal that names the field.

    `audience` is which form the visitor filled in, and it is passed in by the route rather
    than read from the payload. What that form asks is `AUDIENCE_FIELDS`; what it requires is
    `AUDIENCE_REQUIRED`. Everything else is accepted when it is given and validated when it is,
    so an API client may send a case a short form never asked for, and a short form never
    forces somebody to describe one.
    """
    if audience not in AUDIENCE_LABELS:
        raise PilotError("audience", "That is not one of the forms this page serves.")
    required = AUDIENCE_REQUIRED[audience]

    name = _clean(payload.get("name"), MAX_NAME)
    if "name" in required and len(name) < 2:
        raise PilotError("name", "Tell us who is asking.")

    # The team's own name, asked on the team form and read only there, the way an individual's
    # practice name is. It names the team rather than a person, and it is what the answer is
    # addressed to, so a team request is not answered to "(no name given)".
    team_name = _clean(payload.get("team"), MAX_COMPANY) if audience == "team" else ""
    if "team" in required and len(team_name) < 2:
        raise PilotError("team", "Tell us the name of the team.")

    # What is stored is a display name, which is what the pack prints. A practice name is a
    # person's trading name and is never promoted to an organisation: `organisation.name`
    # stays empty for an individual, so nothing downstream can mistake it for an entity.
    if audience == "individual":
        display_name = _clean(payload.get("practice") or payload.get("company"), MAX_COMPANY)
        organisation_name = ""
    else:
        # A team is named by its own name, which its form asks for; a company by the entity
        # buying the review. A team name is not a legal entity, so an organisation is stored
        # when it is given and never demanded of a team, and `billing.legal_name` stays empty
        # however the team is named.
        organisation_name = _clean(payload.get("organisation"), MAX_COMPANY)
        if "organisation" in required and len(organisation_name) < 2:
            raise PilotError("organisation", "Tell us the legal name of the company buying "
                                             "the review.")
        display_name = team_name or organisation_name

    email = _clean(payload.get("email"), MAX_EMAIL)
    if email and not EMAIL_RE.match(email):
        raise PilotError("email", "That email address does not look like one. It is how the "
                                  "answer reaches you, so it has to work.")
    if "email" in required and not EMAIL_RE.match(email):
        raise PilotError("email", "That email address does not look like one. It is how the "
                                  "answer reaches you, so it has to work.")

    # The two questions only one audience is asked. `reason` is why a person wants in;
    # `program` is the program a team is working.
    reason = _clean(payload.get("reason"), MAX_REASON)
    if "reason" in required and len(reason) < MIN_REASON:
        raise PilotError("reason", "Say in a sentence what you want to use this for.")
    program = _clean(payload.get("program"), MAX_PROGRAM)
    if "program" in required and len(program) < 2:
        raise PilotError("program", "Tell us the program you are working on.")

    # The case. Asked on the company form, accepted wherever it is given, required nowhere
    # else: a registration with no case in it is a request a person answers by asking for one.
    package_name = _clean(payload.get("package_name"), 255)
    if package_name and not PACKAGE_RE.match(package_name):
        raise PilotError("package_name", "That is not an Android package name. It looks like "
                                         "com.example.app.")
    if "package_name" in required and not PACKAGE_RE.match(package_name):
        raise PilotError("package_name", "That is not an Android package name. It looks like "
                                         "com.example.app.")

    claims = _claims(payload, required=("claims" in required))

    basis = str(payload.get("authorisation_basis") or "").strip()
    if basis and basis not in BASIS_LABELS:
        raise PilotError("authorisation_basis", "Choose one of the authorisation options.")
    if not basis and "authorisation_basis" in required:
        raise PilotError("authorisation_basis", "Choose one of the authorisation options.")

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
    if not chosen and "evidence_kinds" in required:
        raise PilotError("evidence_kinds", "Say which of these you already have. "
                                           "\"Nothing yet\" is an answer.")
    if "none_yet" in chosen and len(chosen) > 1:
        raise PilotError("evidence_kinds", "\"Nothing yet\" cannot be chosen with something "
                                           "you do have.")

    # The audience's own questions. Read only on the form that asks them, and stored in one
    # block that is the same shape whatever the audience, so the admin side reads it the same
    # way three times rather than guessing which form produced the row.
    detail = {"kind": audience, "name": organisation_name, "role": "", "readers": "",
              "approver": "", "billing": "", "builds": "", "builds_label": ""}
    asked = AUDIENCE_FIELDS[audience]
    if "role" in asked:
        detail["role"] = _clean(payload.get("role"), MAX_ROLE)
    if "readers" in asked:
        detail["readers"] = _clean(payload.get("readers"), MAX_READERS)
    if "approver" in asked:
        detail["approver"] = _clean(payload.get("approver"), MAX_APPROVER)
    if "billing" in asked:
        detail["billing"] = _clean(payload.get("billing"), MAX_BILLING)
    if "builds" in asked:
        detail["builds"] = _choice(payload.get("builds"), BUILDS, "builds", "builds")
        detail["builds_label"] = BUILDS_LABELS[detail["builds"]]

    # The legal entity, when one was actually given. The company form asks for it by name; a
    # team name and a practice name are not entities, and neither is stored as one. An
    # invoice path calls `invoice_identity`, which refuses when this is empty.
    legal_name = organisation_name if audience == "company" else ""

    return {
        "audience": audience,
        "audience_label": AUDIENCE_LABELS[audience],
        "requester": {"name": name, "display_name": display_name, "email": email},
        "organisation": detail,
        "billing": {"legal_name": legal_name,
                    "needed": bool(legal_name),
                    "source": ("stated by the requester on the company form, not verified"
                               if legal_name else "absent")},
        "reason": reason,
        "program": program,
        "package_name": package_name,
        "claims": claims,
        "evidence_kinds": chosen,
        "evidence_labels": [EVIDENCE_LABELS[kind] for kind in chosen],
        "authorisation": {
            "basis": CLIENT_ATTESTED if basis else "",
            "claimed": basis,
            "claimed_label": BASIS_LABELS.get(basis, ""),
            "detail": _clean(payload.get("authorisation_detail"), MAX_DETAIL),
            "checked": False,
        },
        "needed_by": _needed_by(payload.get("needed_by"), today),
        "note": _clean(payload.get("note"), MAX_NOTE),
    }


# ---------------------------------------------------------------- the book
# One field per request in a hash, an index beside it, and a tombstone hash for deletes. The
# earlier shape was one document rewritten on every submission, which loses a request when
# two arrive at once and can resurrect a deleted row when an older write lands over a delete.
# A hash field is written on its own, so two submissions cannot overwrite each other, and a
# delete removes one field rather than rewriting everything.
BOOK_PREFIX = "arsenal:pilot:v2"
LEGACY_PREFIX = "arsenal:pilot:v1"
REQUESTS_KEY = BOOK_PREFIX + ":requests"
INDEX_KEY = BOOK_PREFIX + ":index"
TOMBSTONES_KEY = BOOK_PREFIX + ":tombstones"
SETTINGS_KEY = BOOK_PREFIX + ":settings"
LEGACY_KEY = LEGACY_PREFIX + ":state"


class BookError(Exception):
    """The store refused or broke. The visitor is told nothing was recorded."""


class MemoryBook:
    """The interface, in memory, for tests."""

    kind = "memory"

    def __init__(self):
        self.requests: Dict[str, Dict[str, Any]] = {}
        self.index: List[str] = []
        self.tombstones: Dict[str, Dict[str, Any]] = {}
        self.settings: Dict[str, str] = {}
        self.lock = threading.Lock()

    def setting(self, name):
        return self.settings.get(name)

    def set_setting(self, name, value):
        self.settings[name] = value

    def put(self, record):
        with self.lock:
            self.requests[record["case_id"]] = record
            if record["case_id"] not in self.index:
                self.index.insert(0, record["case_id"])

    def update(self, record):
        with self.lock:
            if record["case_id"] in self.requests:
                self.requests[record["case_id"]] = record

    def get(self, case_id):
        return self.requests.get(case_id)

    def ids(self, limit=None):
        return list(self.index[:limit] if limit else self.index)

    def list(self, limit=None):
        return [self.requests[case_id] for case_id in self.ids(limit)
                if case_id in self.requests]

    def count(self):
        return len(self.requests)

    def delete(self, case_id):
        with self.lock:
            existed = case_id in self.requests
            self.requests.pop(case_id, None)
            self.index = [item for item in self.index if item != case_id]
            self.tombstones[case_id] = {"case_id": case_id, "deleted_at": _iso(time.time())}
            return existed

    def is_deleted(self, case_id):
        return case_id in self.tombstones

    def migrate_legacy(self):
        return {"before": 0, "after": self.count()}


class FileBook:
    """A directory per request, for a local run. Not a deployment's store."""

    kind = "file"

    def __init__(self, path):
        self.path = os.path.abspath(path)

    def _file(self, case_id):
        return os.path.join(self.path, "requests", "%s.json" % case_id)

    # Runtime settings live beside the requests, in the same durable store, so a value the
    # owner set on the page survives a redeploy the same way a request does.
    def setting(self, name):
        try:
            with open(os.path.join(self.path, "settings.json"), "r", encoding="utf-8") as handle:
                return (json.load(handle) or {}).get(name)
        except (OSError, ValueError):
            return None

    def set_setting(self, name, value):
        target = os.path.join(self.path, "settings.json")
        data = {}
        try:
            with open(target, "r", encoding="utf-8") as handle:
                data = json.load(handle) or {}
        except (OSError, ValueError):
            data = {}
        data[name] = value
        os.makedirs(self.path, exist_ok=True)
        temporary = target + ".part"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(data, handle, ensure_ascii=False)
        os.replace(temporary, target)

    def put(self, record):
        directory = os.path.join(self.path, "requests")
        os.makedirs(directory, exist_ok=True)
        target = self._file(record["case_id"])
        temporary = target + ".part"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(record, handle, ensure_ascii=False)
        os.replace(temporary, target)

    def update(self, record):
        if self.get(record["case_id"]) is not None:
            self.put(record)

    def get(self, case_id):
        try:
            with open(self._file(case_id), "r", encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, ValueError):
            return None

    def ids(self, limit=None):
        directory = os.path.join(self.path, "requests")
        try:
            names = [name[:-5] for name in os.listdir(directory) if name.endswith(".json")]
        except OSError:
            return []
        records = [(self.get(case_id) or {}, case_id) for case_id in names]
        ordered = [case_id for record, case_id in
                   sorted(records, key=lambda pair: pair[0].get("submitted_at") or "", reverse=True)]
        return ordered[:limit] if limit else ordered

    def list(self, limit=None):
        return [record for record in (self.get(case_id) for case_id in self.ids(limit))
                if record]

    def count(self):
        return len(self.ids())

    def _tombstones_path(self):
        return os.path.join(self.path, "tombstones.json")

    def _tombstones(self):
        try:
            with open(self._tombstones_path(), "r", encoding="utf-8") as handle:
                payload = json.load(handle)
            return payload if isinstance(payload, dict) else {}
        except (OSError, ValueError):
            return {}

    def delete(self, case_id):
        existed = self.get(case_id) is not None
        try:
            os.remove(self._file(case_id))
        except FileNotFoundError:
            pass
        tombstones = self._tombstones()
        tombstones[case_id] = {"case_id": case_id, "deleted_at": _iso(time.time())}
        os.makedirs(self.path, exist_ok=True)
        with open(self._tombstones_path(), "w", encoding="utf-8") as handle:
            json.dump(tombstones, handle, ensure_ascii=False)
        return existed

    def is_deleted(self, case_id):
        return case_id in self._tombstones()

    def migrate_legacy(self):
        return {"before": 0, "after": self.count()}


class RedisBook:
    """The deployment's store: a hash of requests, an index list, and a tombstone hash."""

    kind = "redis"

    def __init__(self, base):
        self.base = base

    def _command(self, *parts):
        try:
            return self.base._command(*parts)
        except Exception as exc:  # unreachable, refused, quota: all the same to the visitor
            raise BookError(exc.__class__.__name__)

    def setting(self, name):
        return self._command("HGET", SETTINGS_KEY, name) or None

    def set_setting(self, name, value):
        self._command("HSET", SETTINGS_KEY, name, value)

    def put(self, record):
        payload = json.dumps(record, ensure_ascii=False)
        self._command("HSET", REQUESTS_KEY, record["case_id"], payload)
        self._command("LPUSH", INDEX_KEY, record["case_id"])

    def update(self, record):
        """Overwrite a field in place. The index is left alone: this request is already in it."""
        if self.is_deleted(record["case_id"]):
            return
        self._command("HSET", REQUESTS_KEY, record["case_id"],
                      json.dumps(record, ensure_ascii=False))

    def get(self, case_id):
        raw = self._command("HGET", REQUESTS_KEY, case_id)
        if not raw:
            return None
        try:
            return json.loads(raw)
        except ValueError:
            raise BookError("the stored request is not JSON")

    def ids(self, limit=None):
        raw = self._command("LRANGE", INDEX_KEY, 0, (limit - 1) if limit else -1) or []
        seen, ordered = set(), []
        for case_id in raw:
            if case_id not in seen:
                seen.add(case_id)
                ordered.append(case_id)
        return ordered

    def list(self, limit=None):
        ids = self.ids(limit)
        if not ids:
            return []
        raw = self._command("HMGET", REQUESTS_KEY, *ids) or []
        records = []
        for case_id, value in zip(ids, raw):
            if not value:
                # The field is gone (deleted) while the index entry lingered: skip it rather
                # than resurrect it. This is what keeps a delete from coming back.
                continue
            try:
                records.append(json.loads(value))
            except ValueError:
                raise BookError("a stored request is not JSON")
        return records

    def count(self):
        total = self._command("HLEN", REQUESTS_KEY)
        return int(total or 0)

    def delete(self, case_id):
        existed = self._command("HEXISTS", REQUESTS_KEY, case_id)
        # The tombstone goes first: a write that lands after this still finds the field gone
        # and the tombstone present.
        self._command("HSET", TOMBSTONES_KEY, case_id,
                      json.dumps({"case_id": case_id, "deleted_at": _iso(time.time())}))
        self._command("HDEL", REQUESTS_KEY, case_id)
        self._command("LREM", INDEX_KEY, 0, case_id)
        return bool(existed)

    def is_deleted(self, case_id):
        return bool(self._command("HEXISTS", TOMBSTONES_KEY, case_id))

    def migrate_legacy(self):
        """Move the old single-document requests into the new shape, without losing any.

        The old key is left where it is: a move that deletes its source before the copy is
        confirmed is a move nobody can check.
        """
        raw = self._command("GET", LEGACY_KEY)
        before = 0
        if raw:
            try:
                document = json.loads(raw)
                legacy = [item for item in (document.get("requests") or [])
                          if isinstance(item, dict) and item.get("case_id")]
            except ValueError:
                raise BookError("the legacy request document is not JSON")
            before = len(legacy)
            for record in legacy:
                if self._command("HEXISTS", REQUESTS_KEY, record["case_id"]):
                    continue
                self._command("HSET", REQUESTS_KEY, record["case_id"],
                              json.dumps(record, ensure_ascii=False))
                self._command("LPUSH", INDEX_KEY, record["case_id"])
        return {"before": before, "after": self.count()}


def book_from_env():
    """The requests, in a store of their own beside the access state."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return RedisBook(base)
    return FileBook(base.path + DEFAULT_BOOK_PATH_SUFFIX)


def list_requests(book) -> List[Dict[str, Any]]:
    """Newest first, as the admin view reads them, in one shape.

    A request written before claims became a list is upgraded on read, so the admin and the
    answer read one shape and never ask which shape they are holding.
    """
    try:
        return [upgrade(record) for record in book.list()]
    except BookError as exc:
        raise PilotError("", "The pilot requests could not be read: %s" % exc, 503)


def find_by_key(book, key: str) -> Optional[Dict[str, Any]]:
    """A request already stored under this idempotency key, if there is one."""
    if not key:
        return None
    for record in book.list():
        if record.get("idempotency_key") == key:
            return upgrade(record)
    return None


# ---------------------------------------------------------------- notification
# The transport is Telegram, and only Telegram: a send-only bot the owner made himself. There
# is no fallback transport and no default chat: if the two variables are absent the
# announcement is `failed`, which is the correct state.
#
# THE INVARIANT MOVED, deliberately, on 2026-12-26. It used to say the message carried the
# request id, the arrival time and the /admin link and nothing else - no name, no address, no
# claim, no evidence. The owner changed it: the announcement now also carries the audience,
# the name or organisation, the number of claims, and the date the answer is needed by when
# one was given. What it still does not carry is the claim text, the evidence, the email
# address, or anything about the build: Telegram is outside this product's boundary, and the
# message's job is to say a request arrived and which kind, so that whoever wants the detail
# opens /admin. The tests that pinned the old wording were changed with it, and say what they
# now assert.
TELEGRAM_TOKEN_ENV = "TELEGRAM_BOT_TOKEN"
TELEGRAM_CHAT_ENV = "TELEGRAM_CHAT_ID"
TELEGRAM_API_ENV = "TELEGRAM_API_BASE"           # optional; a seam for a stub, not a destination
TELEGRAM_API_DEFAULT = "https://api.telegram.org"
ADMIN_URL_ENV = "ARSENAL_PILOT_ADMIN_URL"

NOTIFY_PENDING = "pending"
NOTIFY_SENT = "sent"
NOTIFY_FAILED = "failed"


def _env(env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    return os.environ if env is None else env


def telegram_token(env: Optional[Dict[str, str]] = None) -> Optional[str]:
    """Read where it is used, never stored, never logged, never echoed."""
    return (_env(env).get(TELEGRAM_TOKEN_ENV) or "").strip() or None


def telegram_chat(env: Optional[Dict[str, str]] = None) -> Optional[str]:
    return (_env(env).get(TELEGRAM_CHAT_ENV) or "").strip() or None


def notification_destination(env: Optional[Dict[str, str]] = None, chat: Optional[str] = None) -> Optional[str]:
    """A label for where the announcement goes: the chat id, which is not a secret."""
    chat = chat or telegram_chat(env)
    return ("telegram:" + chat) if chat else None


CHAT_SETTING = "telegram_chat_id"
CHAT_FROM_ENV = "environment"
CHAT_FROM_STORE = "stored"


def stored_chat(book) -> Optional[str]:
    """The chat id the owner saved from the admin page, if the store keeps one."""
    getter = getattr(book, "setting", None)
    if getter is None:
        return None
    try:
        return (getter(CHAT_SETTING) or "").strip() or None
    except Exception:  # noqa: BLE001 - an unreadable setting is an absent one
        return None


def resolve_chat(env: Optional[Dict[str, str]] = None, book=None) -> Dict[str, Any]:
    """Which chat id an announcement would use, and where it came from.

    The environment wins when both are set: a value someone deliberately put in the
    deployment's configuration is not overridden by one a page saved. The disagreement is
    reported rather than hidden, because a config nobody can explain is worse than one that
    says which half is in force.
    """
    from_env = telegram_chat(env)
    from_store = stored_chat(book) if book is not None else None
    if from_env:
        return {"id": from_env, "source": CHAT_FROM_ENV, "stored": from_store,
                "conflict": bool(from_store and from_store != from_env)}
    if from_store:
        return {"id": from_store, "source": CHAT_FROM_STORE, "stored": from_store,
                "conflict": False}
    return {"id": None, "source": None, "stored": None, "conflict": False}


def admin_url(env: Optional[Dict[str, str]] = None) -> Optional[str]:
    return (_env(env).get(ADMIN_URL_ENV) or "").strip() or None


def _api_base(env: Optional[Dict[str, str]] = None) -> str:
    return ((_env(env).get(TELEGRAM_API_ENV) or TELEGRAM_API_DEFAULT).strip().rstrip("/"))


# What Telegram's own refusals mean, in words a person can act on. The status code alone
# ("403") tells the owner nothing at the moment he needs to know something.
TELEGRAM_REFUSALS = {
    400: "Telegram rejected the message (400). Check TELEGRAM_CHAT_ID: it must be the chat id "
         "the bot was given, not a username.",
    401: "Telegram rejected the bot token (401). TELEGRAM_BOT_TOKEN is wrong or was revoked at "
         "BotFather; issue a new one and set it in Vercel.",
    403: "Telegram refused (403): the bot cannot message that chat yet. Open a chat with the "
         "bot and send it one message, then retry.",
    404: "Telegram answered 404 for that token (404). TELEGRAM_BOT_TOKEN is wrong or the bot "
         "does not exist.",
    429: "Telegram is rate limiting this bot (429). Nothing is lost: retry in a minute.",
}


def _post_json(url: str, payload: Dict[str, Any]) -> None:
    """One POST, five seconds, and a non-2xx is a failure with a sentence attached."""
    import urllib.error
    import urllib.request

    request = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST")
    request.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            if response.status >= 400:
                raise RuntimeError("the destination answered %d" % response.status)
    except urllib.error.HTTPError as error:
        raise RuntimeError(TELEGRAM_REFUSALS.get(
            error.code, "Telegram answered %d and the message was not delivered." % error.code))
    except Exception as error:
        raise RuntimeError("the message could not be sent (%s)." % error.__class__.__name__)


def _get_json(url: str) -> Dict[str, Any]:
    import urllib.request

    with urllib.request.urlopen(url, timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def telegram_notifier(env: Optional[Dict[str, str]] = None, chat: Optional[str] = None):
    """The Bot API, from the token and a chat id the caller resolved. Neither, no notifier."""
    token = telegram_token(env)
    chat = chat or telegram_chat(env)
    if not token or not chat:
        return None
    base = _api_base(env)

    def send(payload: Dict[str, Any]) -> None:
        lines = ["New proof-pack request: " + payload["request_id"]]
        if payload.get("arrived_at"):
            lines.append("Arrived: " + payload["arrived_at"])
        if payload.get("audience"):
            who = str(payload.get("display_name") or "").strip()
            lines.append("Asking as: " + str(payload["audience"]) + ((" - " + who) if who else ""))
        if payload.get("claims"):
            lines.append("Claims: %d" % int(payload["claims"]))
        if payload.get("needed_by"):
            lines.append("Needed by: " + str(payload["needed_by"]))
        if payload.get("admin_url"):
            lines.append(payload["admin_url"])
        _post_json(base + "/bot" + token + "/sendMessage",
                   {"chat_id": chat, "text": "\n".join(lines),
                    "disable_web_page_preview": True})

    return send


READ_FAILED = "The bot could not be read, so nothing was shown. Nothing was changed."


def latest_chat_id(env: Optional[Dict[str, str]] = None) -> str:
    """The chat id of the bot's most recent message, read with getUpdates.

    It reads and displays; it sends nothing and registers nothing. The refusal is the same
    whether the token is absent, wrong, or the call failed, so the page says nothing about
    which of those it is.
    """
    token = telegram_token(env)
    if not token:
        raise PilotError("", READ_FAILED, 503)
    url = (_api_base(env) + "/bot" + token +
           "/getUpdates?limit=1&offset=-1&allowed_updates=%5B%22message%22%5D")
    try:
        payload = _get_json(url)
    except Exception:
        raise PilotError("", READ_FAILED, 503)
    if not isinstance(payload, dict) or not payload.get("ok"):
        raise PilotError("", READ_FAILED, 503)
    updates = payload.get("result") or []
    if not updates:
        raise PilotError("", "The bot has no messages yet. Send it one message, then reload.",
                         409)
    update = updates[-1] if isinstance(updates, list) else {}
    message = (update.get("message") or update.get("channel_post") or {})
    chat = message.get("chat") or {}
    chat_id = chat.get("id")
    if chat_id is None:
        raise PilotError("", "The last update carries no chat id. Send the bot a message.",
                         409)
    return str(chat_id)


def notify(book, record: Dict[str, Any], notifier=None,
           env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Announce a stored request: the id and the admin link, and nothing about the customer.

    The visitor's answer never depends on this. A request that was stored and not announced
    is still a stored request, and its state says so until somebody retries it.
    """
    resolved = resolve_chat(env, book)
    send = notifier if notifier is not None else telegram_notifier(env, chat=resolved["id"])
    state = dict(record.get("notification") or {})
    state.setdefault("attempts", 0)
    state["destination"] = notification_destination(env, chat=resolved["id"])
    # Which of the two sources this announcement used, so a reader of the record can tell a
    # value set in the deployment from one saved on the page.
    state["chat_source"] = resolved["source"]
    if send is not None and not admin_url(env):
        # A message with a relative or empty link is a message a human has to decode. Without
        # the link configured, the announcement is a failure that says which key is missing.
        state.update({"state": NOTIFY_FAILED,
                      "last_error": "the /admin link is not configured: set " + ADMIN_URL_ENV})
        record["notification"] = state
        try:
            book.update(record)
        except Exception:
            pass
        return record
    if send is None:
        # Nothing is configured to receive it. That is a failed announcement, not a pending one:
        # nobody will be told, and /admin says which key is missing until somebody retries it.
        # The sentence names the variable, never its value.
        if not telegram_token(env):
            missing = "the bot token is not configured: set " + TELEGRAM_TOKEN_ENV
        else:
            missing = ("the chat id is not configured: set " + TELEGRAM_CHAT_ENV +
                       ", or read it from /admin with the bot's chat id button, which stores it")
        state.update({"state": NOTIFY_FAILED, "last_error": missing})
    else:
        payload = {"event": "pilot_request", "request_id": record["case_id"],
                   "arrived_at": record.get("submitted_at"),
                   "audience": record.get("audience_label"),
                   "display_name": (record.get("requester") or {}).get("display_name"),
                   "claims": len(record.get("claims") or []),
                   "needed_by": record.get("needed_by") or "",
                   "admin_url": admin_url(env)}
        try:
            send(payload)
        except Exception as exc:
            # A sentence, not a class name: this line is what the owner reads in /admin.
            state.update({"state": NOTIFY_FAILED, "last_error": str(exc) or exc.__class__.__name__})
            state["attempts"] = int(state.get("attempts") or 0) + 1
        else:
            state.update({"state": NOTIFY_SENT, "last_error": None, "sent_at": _iso(time.time())})
            state["attempts"] = int(state.get("attempts") or 0) + 1
    record["notification"] = state
    try:
        book.update(record)
    except Exception:
        # The request itself is stored. The notification state that could not be written is
        # exactly what /admin shows as pending, which is the truth.
        pass
    return record


def notifier_status(env: Optional[Dict[str, str]] = None, book=None) -> Dict[str, Any]:
    """Whether an announcement can be sent at all, and which variable is missing.

    The admin view asks this before it retries anything: a retry that fails with the same
    missing key is noise in the record, not an attempt. The sentence names the variable and
    never its value. A chat id the owner stored from the page counts as configured; which of
    the two is in force is reported beside the answer.
    """
    resolved = resolve_chat(env, book)
    missing = []
    if not telegram_token(env):
        missing.append(TELEGRAM_TOKEN_ENV)
    if not resolved["id"]:
        missing.append(TELEGRAM_CHAT_ENV)
    if not admin_url(env):
        missing.append(ADMIN_URL_ENV)
    return {"configured": not missing, "missing": missing,
            "chat_source": resolved["source"], "chat_conflict": resolved["conflict"]}


def announcement_counts(requests) -> Dict[str, int]:
    """How the announcements stand: one number per state, for the needs-attention block."""
    counts = {NOTIFY_SENT: 0, NOTIFY_FAILED: 0, NOTIFY_PENDING: 0}
    for record in requests or []:
        state = str(((record or {}).get("notification") or {}).get("state") or NOTIFY_PENDING)
        counts[state if state in counts else NOTIFY_PENDING] += 1
    return counts


# ---------------------------------------------------------------- the write
def durable(book, env: Optional[Dict[str, str]] = None) -> bool:
    """Whether this store survives a redeploy, which is the only kind worth writing to."""
    source = os.environ if env is None else env
    if getattr(book, "kind", "") in ("redis", "memory"):
        return True
    return not (source.get("VERCEL") or source.get("AWS_LAMBDA_FUNCTION_NAME"))


NOT_RECORDED = ("The request could not be recorded, so it was not taken. Nothing was stored. "
                "Try again in a moment.")


def submit(payload: Dict[str, Any], book, *, address_hash: Optional[str] = None,
           now: Optional[float] = None, notifier=None,
           env: Optional[Dict[str, str]] = None,
           audience: str = DEFAULT_AUDIENCE,
           email_notifier=None, email_settings_store=None) -> Dict[str, Any]:
    """Record a request, then announce it. It issues nothing: no case work, no pack, no access."""
    record = normalise(payload, audience=audience)
    key = str(payload.get("idempotency_key") or "").strip()[:64]
    if key:
        try:
            existing = find_by_key(book, key)
        except BookError:
            existing = None
        if existing:
            return existing
    moment = time.time() if now is None else now
    record.update({
        "case_id": "case_" + secrets.token_hex(6),
        "submitted_at": _iso(moment),
        "status": request_status(record["claims"]),
        "address_hash": address_hash,
        "idempotency_key": key or None,
        "next": NEXT_SENTENCE,
    })

    if not durable(book, env):
        raise PilotError("", NOT_RECORDED, 503)
    try:
        count = book.count()
    except BookError:
        raise PilotError("", NOT_RECORDED, 503)
    if count >= MAX_REQUESTS:
        raise PilotError(
            "",
            "The pilot queue is at its limit, so this request was not recorded. Nothing was "
            "stored. Try again once the queue has been worked through.",
            503,
        )
    try:
        book.put(record)
    except Exception:
        raise PilotError("", NOT_RECORDED, 503)

    # Only now, with the record written, is the visitor told it was received. The
    # announcement follows, and it cannot change that answer.
    record = notify(book, record, notifier=notifier, env=env)
    # One trigger, two destinations: the Telegram message above and this email read
    # the same stored case, so a change to what counts as "a request arrived" cannot
    # move one without the other. The email renders the address; the Telegram message
    # deliberately does not, and that stays its own documented invariant.
    _email_the_case(book, record, notifier=email_notifier, env=env,
                    settings_store=email_settings_store)
    return record


def _email_the_case(book, record: Dict[str, Any], notifier=None,
                    env: Optional[Dict[str, str]] = None, settings_store=None) -> None:
    """The second destination for the same event. A failure here changes nothing."""
    try:
        from engine import access_notifications
        access_notifications.notify_pilot(book, record, notifier=notifier, env=env,
                                          settings_store=settings_store)
    except Exception:  # noqa: BLE001 - the case is stored; the announcement is not the record
        pass


def retry_notification(case_id: str, book, notifier=None,
                       env: Optional[Dict[str, str]] = None,
                       email_notifier=None, email_settings_store=None) -> Dict[str, Any]:
    """Try the announcement again for one request. It never touches the request itself.

    Both destinations are retried from the one action: a retry that re-sent the Telegram
    message and left the email failed would make the page's own retry a half-answer.
    """
    record = book.get(str(case_id or "").strip())
    if record is None:
        raise PilotError("", "No request with that case id.", 404)
    record = notify(book, upgrade(record), notifier=notifier, env=env)
    _email_the_case(book, record, notifier=email_notifier, env=env,
                    settings_store=email_settings_store)
    return record


def answer_for(case_id: str, book) -> Dict[str, Any]:
    """The answer a person sends, built from the stored request and nothing else."""
    record = book.get(str(case_id or "").strip())
    if record is None:
        raise PilotError("", "No request with that case id.", 404)
    record = upgrade(record)
    return {"case_id": record.get("case_id"), "answer": render_answer(record)}


def set_claim_status(case_id: str, index: Any, status: Any, book) -> Dict[str, Any]:
    """Decide one claim. The request stays one unit; its own status is derived from its claims.

    This is what keeps "one claim rejected, two accepted" a fact about a request rather than
    a reason to split it into three rows: the decision lands on the claim, and the request's
    state is recomputed from all of them.
    """
    record = book.get(str(case_id or "").strip())
    if record is None:
        raise PilotError("", "No request with that case id.", 404)
    record = upgrade(record)
    claims = list(record.get("claims") or [])
    try:
        position = int(index)
    except (TypeError, ValueError):
        raise PilotError("index", "Give the claim's position in the request, counting from 1.")
    if position < 1 or position > len(claims):
        raise PilotError("index", "This request has no claim at position %s: it holds %d."
                         % (index, len(claims)))
    wanted = str(status or "").strip()
    if wanted not in CLAIM_STATUSES:
        raise PilotError("status", "A claim's status is one of: %s." % ", ".join(CLAIM_STATUSES))
    claim = dict(claims[position - 1])
    claim["status"] = wanted
    claim["decided_at"] = _iso(time.time())
    claims[position - 1] = claim
    record["claims"] = claims
    record["status"] = request_status(claims)
    record["decided_at"] = _iso(time.time())
    try:
        book.update(record)
    except Exception:
        raise PilotError("", "The decision could not be stored. Nothing was changed.", 503)
    return record


def delete(case_id: str, book) -> Dict[str, Any]:
    """Remove exactly one request by its case id, and leave a tombstone with no data in it."""
    wanted = str(case_id or "").strip()
    try:
        existed = book.delete(wanted)
    except BookError as exc:
        raise PilotError("", "The request could not be deleted: %s" % exc, 503)
    if not existed:
        raise PilotError("", "No request with that case id.", 404)
    return {"deleted": wanted, "remaining": book.count()}


def ensure_migrated(book) -> Dict[str, int]:
    """Move the old single-document requests across once, so one deploy turns the door on.

    The first request to the admin list does it: if the new hash holds nothing and the old key
    does, the old rows are copied and the counts are returned. Running it twice is a no-op, and
    the old key is left where it is.
    """
    try:
        if book.count():
            return {"before": 0, "after": book.count()}
        return book.migrate_legacy()
    except BookError as exc:
        raise PilotError("", "The requests could not be read: %s" % exc, 503)


def migrate(book) -> Dict[str, int]:
    """Move any requests in the old single-document shape into this one, and count both."""
    try:
        return book.migrate_legacy()
    except BookError as exc:
        raise PilotError("", "The migration could not run: %s" % exc, 503)


def render_answer(record: Dict[str, Any]) -> str:
    """The answer a person sends, as plain text: what was asked and what happens next."""
    requester = record.get("requester") or {}
    authorisation = record.get("authorisation") or {}
    organisation = record.get("organisation") or {}
    sender = ", ".join(part for part in (requester.get("name"),
                                         requester.get("display_name")) if part)
    lines = [
        "Pilot request %s" % record.get("case_id", ""),
        "",
        "Received %s" % record.get("submitted_at", ""),
        "Asking as: %s" % ((record.get("audience_label") or "Individual")
                            + ((" - " + organisation["name"]) if organisation.get("name")
                               else "")),
        "From %s <%s>" % (sender or "(no name given)",
                          requester.get("email") or "no email given"),
    ]
    if record.get("reason"):
        lines.append("Wants it for: %s" % record["reason"])
    if record.get("program"):
        lines.append("Program: %s" % record["program"])
    if organisation.get("role"):
        lines.append("Their role: %s" % organisation["role"])
    if organisation.get("readers"):
        lines.append("Who else reads the pack: %s" % organisation["readers"])
    if organisation.get("approver"):
        lines.append("Approves the fee: %s" % organisation["approver"])
    if organisation.get("billing"):
        lines.append("Billing: %s" % organisation["billing"])
    if organisation.get("builds_label"):
        lines.append("Scope asked for: %s" % organisation["builds_label"])
    claims = record.get("claims") or []
    lines += [
        "Build: %s" % (record.get("package_name") or "no build named yet"),
        # The count is named, so somebody who bought three is not answered as though they
        # bought one, and a request that carries no case says that rather than printing 0.
        ("Claims: %d (one build covers up to three)" % len(claims)) if claims
        else "Claims: none yet - this request describes no case, so the first answer asks for one",
    ]
    for position, claim in enumerate(claims, 1):
        derived = claim.get("class") or {}
        lines.append("  C-%d %s - %s" % (position,
                                         claim.get("status", CLAIM_STATUS_REQUESTED),
                                         claim.get("sentence", "")))
        lines.append("      class %s, %s: %s" % (derived.get("value", UNKNOWN_CLASS),
                                                derived.get("basis", "derived"),
                                                derived.get("source", "")))
    lines += [
        "Evidence held: %s" % (", ".join(record.get("evidence_labels") or [])
                               or "nothing stated yet"),
        ("Authorisation claimed: %s (recorded as %s, not checked)"
         % (authorisation.get("claimed_label"), authorisation.get("basis"))
         if authorisation.get("claimed") else "Authorisation: not stated yet"),
        "Needed by: %s" % (record.get("needed_by") or "no fixed date"),
        "",
        record.get("next", NEXT_SENTENCE),
    ]
    if record.get("note"):
        lines += ["", "Their note:", record["note"]]
    return "\n".join(lines) + "\n"
