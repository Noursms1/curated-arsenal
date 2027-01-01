# -*- coding: utf-8 -*-
"""A test-account session: what lets a tool act as the researcher's own account.

Most findings that matter - IDOR, broken access control, anything behind a
login - cannot be reached as an anonymous visitor. A session is the material
that closes that gap, and it is also the most dangerous thing this app can
hold, so the rules come before the feature:

  * the material is sealed at rest and never appears in readable form in
    anything durable: not in stdout, stderr, evidence, a finding, a report
    block, the history document, the export, or a log line;
  * a session belongs to one program and one host. Another program, or another
    host, is refused: no fallback, no nearest match;
  * a program that forbids automated or authenticated testing keeps its
    sessions unused, and the run says which rule refused it;
  * the account is one the user owns. A session that does not say so is
    refused rather than assumed;
  * what a run records about a session is its label and that the account is the
    user's, never the material.

Operational note, 2026-12-19: the default connected Google account on this
deployment is a revoked grant (nsmsos30@gmail.com). The working one is
nsmsos123@gmail.com, connection gmailacct-01MA7JDS6ZV6TVWQ7GWVEGDC5A, and it is
not the default. Any session material read from mail must name that connection
explicitly, because a call that omits the account aims at the dead grant and
fails in a way that looks like the mail is missing rather than the grant being
revoked.
"""
from __future__ import annotations

import base64
import json
import os
import re
from urllib.parse import urlsplit
import urllib.error
import urllib.request
from typing import Any, Dict, Iterable, List, Optional

from engine import access, engagements, program_rules, scope

STORE_KEY_SUFFIX = ":sessions"
DOC_VERSION = 1
KEY_ENV = "ARSENAL_SESSION_KEY"

MAX_COOKIES = 40
MAX_HEADERS = 20
MAX_MATERIAL_BYTES = 16 * 1024
MAX_LABEL = 64

REDACTED = "[redacted]"

# Two proofs, and they are not the same claim. A page that answers 401 to an anonymous
# request and 200 with the session proves the session is signed in; it does not prove which
# account is behind it. Only a marker the page carries for this account does that, so the
# record says which of the two it has instead of calling both "verified".
PROOF_IDENTITY = "identity"
PROOF_AUTHENTICATED_ONLY = "authenticated_only"
PROOF_LEVELS = (PROOF_IDENTITY, PROOF_AUTHENTICATED_ONLY)

# A header that would change how the request itself is framed is not session
# material; sending it would rewrite the request rather than authenticate it.
FORBIDDEN_HEADERS = frozenset({
    "host", "content-length", "connection", "transfer-encoding", "cookie",
})

_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$")
_COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")
_HEADER_NAME_RE = re.compile(r"^[A-Za-z0-9\-]{1,64}$")

# What a policy says about testing that is not anonymous. A keyword reading is
# all there is for a program with no profile, so it is reported as a reading
# and quotes the sentence it stood on, the same way the automation rules do.
_AUTH_TOPICS = (
    "authenticated", "logged-in", "logged in", "test account", "test accounts",
    "your own account", "credentials", "user session",
)
_MANUAL_TOPICS = (
    "manual testing", "tested manually", "manual only", "by hand",
)
_PROHIBITIONS = (
    "not permitted", "not allowed", "prohibited", "forbidden", "do not",
    "don't", "must not", "may not", "no automated", "no authenticated",
    "only manual", "manual only", "must be manual",
)


class SessionError(RuntimeError):
    """A session could not be built, stored or opened.

    The code is what a caller can act on: "no_session_key" is a deployment that
    cannot seal anything, "invalid_session" is the material, "label_in_use" is a
    name already taken for another program or host.
    """

    def __init__(self, code: str = "invalid_session", message: str = ""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


class SessionRefused(Exception):
    """This session may not be used for this run, and the reason says why."""

    def __init__(self, reason: str, message: str, detail: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.detail = detail or {}

    def as_dict(self) -> Dict[str, Any]:
        return {"reason": self.reason, "message": self.message, **self.detail}


# ------------------------------------------------------------------ storage
def key_from_env(env: Optional[Dict[str, str]] = None) -> bytes:
    """The sealing key, from the deployment's environment.

    Sessions cannot be stored unsealed, so a deployment without a key stores no
    sessions and says so rather than writing material to disk in the clear.
    """
    source = os.environ if env is None else env
    raw = str(source.get(KEY_ENV) or "").strip()
    if not raw:
        raise SessionError(
            "no_session_key",
            "Sessions are sealed with %s, which is not set on this deployment, so "
            "no session can be stored or opened." % KEY_ENV,
        )
    try:
        key = base64.urlsafe_b64decode(raw.encode("utf-8"))
    except Exception:  # noqa: BLE001 - a bad key is a configuration error
        raise SessionError("bad_session_key", "%s is not valid base64." % KEY_ENV)
    if len(key) != 32:
        raise SessionError(
            "bad_session_key",
            "%s must be 32 bytes, base64-encoded (44 characters)." % KEY_ENV,
        )
    return key


def store_from_env():
    """The deployment's store, under a key of its own for sessions."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(
            base.url, base.token, "%s%s" % (base.prefix, STORE_KEY_SUFFIX)
        )
    return access.FileStateStore(base.path + ".sessions.json")


def _now() -> str:
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _fernet(key: bytes):
    from cryptography.fernet import Fernet

    return Fernet(base64.urlsafe_b64encode(key))


def seal(material: Dict[str, Any], key: bytes) -> str:
    return _fernet(key).encrypt(json.dumps(material, sort_keys=True).encode("utf-8")).decode("ascii")


def unseal(token: str, key: bytes) -> Dict[str, Any]:
    from cryptography.fernet import InvalidToken

    try:
        raw = _fernet(key).decrypt(str(token).encode("ascii"))
    except (InvalidToken, ValueError, TypeError):
        raise SessionError(
            "session_unreadable",
            "This session cannot be opened with the key this deployment holds. It "
            "was sealed with a different one, so its material is not readable here.",
        )
    try:
        return json.loads(raw.decode("utf-8"))
    except ValueError:
        raise SessionError("session_unreadable", "This session's sealed material is not readable.")


# -------------------------------------------------------------------- model
def _text(value: Any, field: str, limit: int = 256) -> str:
    if not isinstance(value, str):
        raise SessionError("invalid_session", "%s must be a string." % field)
    text = value.strip()
    if not text:
        raise SessionError("invalid_session", "%s is required." % field)
    if len(text) > limit:
        raise SessionError("invalid_session", "%s is too long." % field)
    if "\r" in text or "\n" in text:
        raise SessionError("invalid_session", "%s must not contain a line break." % field)
    return text


def _pairs(raw: Any, field: str, name_re: re.Pattern, limit: int) -> Dict[str, str]:
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise SessionError("invalid_session", "%s must be an object of name/value pairs." % field)
    if len(raw) > limit:
        raise SessionError("invalid_session", "%s holds more than %d entries." % (field, limit))
    out: Dict[str, str] = {}
    for name, value in raw.items():
        key = _text(name, "%s name" % field, 64)
        if not name_re.match(key):
            raise SessionError("invalid_session", "%s name %r is not a valid name." % (field, key))
        out[key] = _text(value, "%s value for %s" % (field, key), 4096)
    return out


def _verified(block: Any) -> Dict[str, Any]:
    """What proved the session is authenticated, or a refusal.

    Cookies coming back is not proof: a site hands cookies to an anonymous
    visitor. The proof is a URL only the account can see, and what it answered.
    """
    if not isinstance(block, dict) or block.get("authenticated") is not True:
        raise SessionError(
            "unverified_session",
            "A session is stored only once a request proved it is authenticated. "
            "Fetch a page only the account can see and record what it answered.",
        )
    url = str(block.get("url") or "").strip()
    if not url:
        raise SessionError(
            "unverified_session",
            "The verification must name the URL that was fetched, so the next reader "
            "can repeat it.",
        )
    out: Dict[str, Any] = {"authenticated": True, "url": url}
    status = block.get("status")
    if isinstance(status, int):
        out["status"] = status
    anonymous = block.get("anonymous_status")
    if isinstance(anonymous, int):
        out["anonymous_status"] = anonymous
    marker = str(block.get("marker") or "").strip()
    if marker:
        out["marker"] = marker[:200]
    # The level is read from what the proof carries, never from what it says about itself:
    # a block claiming identity without a marker would be a stronger claim than the proof.
    out["proof_level"] = PROOF_IDENTITY if marker else PROOF_AUTHENTICATED_ONLY
    claimed = str(block.get("proof_level") or "").strip()
    if claimed and claimed != out["proof_level"]:
        raise SessionError(
            "unverified_session",
            "The proof says it reached %r, and what it carries is %r: a marker is what "
            "makes a proof about the account rather than about being signed in."
            % (claimed, out["proof_level"]),
        )
    return out


def _core(payload: Dict[str, Any]) -> Dict[str, Any]:
    """The session's own fields, checked, before anything proved who it is.

    Split from normalise so the proof can be performed on checked fields: the
    host and the material have to be validated before they are used to fetch
    anything, and the proof is what normalise then records.
    """
    if not isinstance(payload, dict):
        raise SessionError("invalid_session", "A session must be an object.")
    label = _text(payload.get("label"), "label", MAX_LABEL)
    if not _LABEL_RE.match(label):
        raise SessionError(
            "invalid_session",
            "A session label may contain letters, digits, spaces, dot, dash and "
            "underscore, and must start with a letter or digit.",
        )
    program = engagements.normalise_program(payload.get("program"))
    host = scope.normalise_host(_text(payload.get("host"), "host", 255))
    cookies = _pairs(payload.get("cookies"), "cookie", _COOKIE_NAME_RE, MAX_COOKIES)
    headers = _pairs(payload.get("headers"), "header", _HEADER_NAME_RE, MAX_HEADERS)
    for name in headers:
        if name.lower() in FORBIDDEN_HEADERS:
            raise SessionError(
                "invalid_session",
                "%r is not session material: it changes the request rather than "
                "authenticating it." % name,
            )
    if not cookies and not headers:
        raise SessionError(
            "invalid_session",
            "A session needs a cookie, an authorization header, or both.",
        )
    if not payload.get("account_owned", False):
        raise SessionError(
            "account_not_owned",
            "A session is only for an account the user owns. This one does not say so.",
        )
    size = len(json.dumps({"cookies": cookies, "headers": headers}).encode("utf-8"))
    if size > MAX_MATERIAL_BYTES:
        raise SessionError(
            "invalid_session",
            "This session's material is larger than %d bytes." % MAX_MATERIAL_BYTES,
        )
    return {
        "label": label,
        "program": program,
        "host": host,
        "cookies": cookies,
        "headers": headers,
        "account_owned": True,
        "created_at": str(payload.get("created_at") or _now()),
    }


def normalise(payload: Dict[str, Any], verified: Optional[Dict[str, Any]] = None,
              owner: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """One session, checked, with the material kept separate from its labels.

    ``verified`` is the proof the server observed for this session. It is passed
    in rather than read from the payload because a caller asserting its own
    session is authenticated is not a proof; the only block accepted from the
    payload is one a caller stored before this check existed, and the route
    supplies the observed one.
    """
    session = _core(payload)
    session["verified"] = _verified(
        verified if verified is not None else payload.get("verified")
    )
    session["owner"] = _clean_owner(owner)
    return session


# ------------------------------------------------------------- the proof
# A session is stored only once a request proved it is authenticated, and the
# proof has to be something this server observed rather than something the
# caller asserts. Two GETs go to the session's own host: one without the
# material, one with it. The page has to tell them apart, or it proves nothing -
# a page that answers the same to an anonymous visitor hands cookies to anyone
# and says nothing about who is signed in.

VERIFY_MAX_BYTES = 64 * 1024
VERIFY_TIMEOUT_SECONDS = 10.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is not an answer.

    Following one would let the proof land on a different page - often a login
    page that answers 200 to everybody - so a redirect is refused and reported.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _fetch(url: str, session: Optional[Dict[str, Any]], timeout: float):
    """One GET, with the session's material or without it. Returns (status, text)."""
    headers: Dict[str, str] = {}
    if session:
        headers.update(session.get("headers") or {})
        cookies = "; ".join("%s=%s" % (name, value)
                            for name, value in (session.get("cookies") or {}).items())
        if cookies and not any(name.lower() == "cookie" for name in headers):
            headers["Cookie"] = cookies
    request = urllib.request.Request(url, headers=headers, method="GET")
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 0) or response.getcode() or 0)
            body = response.read(VERIFY_MAX_BYTES)
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            body = exc.read(VERIFY_MAX_BYTES)
        except Exception:  # noqa: BLE001 - a refused page has no body we need
            body = b""
    except Exception as exc:  # noqa: BLE001 - a fetch that failed is a refusal
        raise SessionError(
            "unverified_session",
            "The verification page could not be fetched (%s). Nothing was stored."
            % exc.__class__.__name__,
        )
    return status, body.decode("utf-8", "replace")


def verify_url(session: Dict[str, Any], url: str, marker: Optional[str] = None,
               timeout: float = VERIFY_TIMEOUT_SECONDS) -> Dict[str, Any]:
    """Fetch a page only this account can see, twice, and record what it answered.

    The URL must be on the session's own host: the proof may not reach anywhere
    the session could not be used.
    """
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise SessionError("unverified_session", "The verification URL must be an http or https URL.")
    try:
        host = scope.normalise_host(parts.hostname)
    except Exception:  # noqa: BLE001 - a host we cannot read is a refusal
        raise SessionError("unverified_session", "The verification URL has no usable host.")
    if host != str(session.get("host") or ""):
        raise SessionError(
            "unverified_session",
            "The verification URL must be on %s, the host this session belongs to."
            % (session.get("host") or "the session's host"),
        )
    marker = (marker or "").strip()[:200]

    anonymous_status, anonymous_text = _fetch(url, None, timeout)
    signed_in_status, signed_in_text = _fetch(url, session, timeout)

    if 300 <= signed_in_status < 400:
        raise SessionError(
            "unverified_session",
            "The verification page redirected (HTTP %d) instead of answering, which means it "
            "is not a page this account can see. Nothing was stored." % signed_in_status,
        )
    if signed_in_status >= 400:
        raise SessionError(
            "unverified_session",
            "The verification page answered HTTP %d with this session's material, so "
            "the account is not signed in. Nothing was stored." % signed_in_status,
        )
    if marker:
        if marker not in signed_in_text:
            raise SessionError(
                "unverified_session",
                "The verification page answered HTTP %d but did not contain the marker, "
                "so it is not the page that was meant to prove the account." % signed_in_status,
            )
        if anonymous_status < 400 and marker in anonymous_text:
            raise SessionError(
                "unverified_session",
                "The same page answers with the same marker to an anonymous request, so it "
                "proves nothing about the account. Pick a page only the account can see.",
            )
    elif anonymous_status < 400:
        raise SessionError(
            "unverified_session",
            "The verification page answers HTTP %d to an anonymous request too, so it proves "
            "nothing about the account. Give a page that refuses an anonymous visitor, or a "
            "marker only the account can see." % anonymous_status,
        )

    out: Dict[str, Any] = {"authenticated": True, "url": url, "status": signed_in_status}
    if marker:
        out["marker"] = marker
    out["anonymous_status"] = anonymous_status
    out["proof_level"] = PROOF_IDENTITY if marker else PROOF_AUTHENTICATED_ONLY
    return out


def prove_material(payload: Dict[str, Any], verify: Any,
                   timeout: float = VERIFY_TIMEOUT_SECONDS) -> Dict[str, Any]:
    """The proof for the session described by ``payload``, or a refusal.

    The fields are checked first, so the material is never used to fetch
    anything before its host and its shape are known to be valid.
    """
    core = _core(payload)
    block = verify if isinstance(verify, dict) else {}
    url = str(block.get("url") or "").strip()
    if not url:
        raise SessionError(
            "unverified_session",
            "A session is stored only once a request proved it is authenticated. Give the "
            "URL of a page only this account can see: the server fetches it with this "
            "material before anything is stored.",
        )
    return verify_url(core, url, str(block.get("marker") or "").strip() or None, timeout=timeout)


def material_of(session: Dict[str, Any]) -> Dict[str, Any]:
    return {"cookies": dict(session.get("cookies") or {}),
            "headers": dict(session.get("headers") or {})}


def _clean_owner(owner: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """A caller as a session records it, or None for one that names nobody."""
    from .history import owner_of

    return owner_of({"owner": owner})


def _belongs_to(session: Dict[str, Any], owner: Optional[Dict[str, Any]]) -> bool:
    """Whether this caller may read this session, by the rule runs already use."""
    from .history import belongs_to

    return belongs_to(session, owner)


def _proof_block(value: Any) -> Any:
    """The proof block as a reader keeps it: the level read from what it carries.

    A block that arrives from storage or from a caller is not trusted about its own
    strength: the level is the marker, not the claim.
    """
    if not isinstance(value, dict):
        return value
    block = dict(value)
    marker = str(block.get("marker") or "").strip()
    block["proof_level"] = PROOF_IDENTITY if marker else PROOF_AUTHENTICATED_ONLY
    return block


def metadata_of(session: Dict[str, Any]) -> Dict[str, Any]:
    """What may be shown or recorded: the labels, never the material."""
    return {
        "label": session.get("label"),
        "program": session.get("program"),
        "host": session.get("host"),
        "account_owned": bool(session.get("account_owned")),
        "verified": _proof_block(session.get("verified")),
        "created_at": session.get("created_at"),
        # Who stored it. A session sealed before this field existed has no owner,
        # and an ownerless session is admin-only until it is claimed.
        "owner": session.get("owner"),
    }


class SessionStore:
    """Sessions, sealed, in the deployment's own state store."""

    def __init__(self, store=None, key: Optional[bytes] = None):
        self.key = key if key is not None else key_from_env()
        self.store = store if store is not None else store_from_env()

    def _load(self) -> Dict[str, Any]:
        try:
            doc = self.store.load_doc()
        except access.StateUnavailable as exc:
            raise SessionError("sessions_unavailable", "Sessions could not be read: %s" % exc)
        if not isinstance(doc, dict):
            return {"version": DOC_VERSION, "sessions": {}}
        doc.setdefault("version", DOC_VERSION)
        rows = doc.get("sessions")
        doc["sessions"] = rows if isinstance(rows, dict) else {}
        return doc

    def _save(self, doc: Dict[str, Any]) -> None:
        try:
            self.store.save_doc(doc)
        except access.StateUnavailable as exc:
            raise SessionError("sessions_unavailable", "Sessions could not be written: %s" % exc)

    def save(self, payload: Dict[str, Any],
             verified: Optional[Dict[str, Any]] = None,
             owner: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        session = normalise(payload, verified=verified, owner=owner)
        doc = self._load()
        existing = doc["sessions"].get(session["label"])
        if existing:
            # Storing a label is not a way to acquire it. The label is the key of
            # this store, so without these checks a caller that knows a label (and
            # the program and host, both public) overwrites another caller's sealed
            # session, or takes over one recorded before owners existed - and with
            # it the sign-in the material carries.
            kept = _clean_owner(existing.get("owner"))
            if session["owner"] is None:
                # A re-save from a caller that names no owner keeps the owner the
                # session already had: ownership is set when it is stored, not
                # silently dropped by the next write.
                session["owner"] = kept
            elif kept is None or not _belongs_to(existing, session["owner"]):
                # One answer for both cases, and one that says nothing about which it
                # is. Two codes here would tell a caller whether a label belongs to
                # another caller or to a session recorded before ownership existed,
                # which is the existence this surface answers 404 to everywhere else.
                raise SessionError(
                    "label_unavailable",
                    "A session called %r is not available here. Pick another label."
                    % session["label"],
                )
        if existing and (existing.get("program") != session["program"]
                         or existing.get("host") != session["host"]):
            raise SessionError(
                "label_in_use",
                "A session called %r already exists for %s on %s. Pick another label."
                % (session["label"], existing.get("program"), existing.get("host")),
            )
        doc["sessions"][session["label"]] = {
            **metadata_of(session),
            "sealed": seal(material_of(session), self.key),
        }
        self._save(doc)
        return metadata_of(session)

    def list(self, program: Optional[str] = None,
             owner: Optional[Dict[str, Any]] = None) -> List[Dict[str, Any]]:
        """The sessions this caller may see: its own, or every one for the admin.

        The program filter is not a permission: a program is public, so filtering
        by it listed every caller's session to every caller. The owner filter is
        the permission, and it is the same rule runs use.
        """
        rows = self._load()["sessions"].values()
        out = [metadata_of(row) for row in rows
               if (program is None or row.get("program") == program)
               and _belongs_to(row, owner)]
        return sorted(out, key=lambda item: str(item.get("label")))

    def get(self, label: str) -> Optional[Dict[str, Any]]:
        row = self._load()["sessions"].get(str(label))
        return metadata_of(row) if row else None

    def open(self, label: str, owner: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """The session with its material, for the run that may use it.

        Opening a session is a credential read: what comes back is the cookies the
        sign-in was sealed from. So it is the caller's own or nothing, and the
        refusal for a row that is not the caller's is the same one an unknown label
        gets - whether another caller's session exists under a label is that
        caller's information. A session recorded before ownership existed belongs to
        no caller, so no caller opens it.
        """
        row = self._load()["sessions"].get(str(label))
        if not row or (owner is not None and not _belongs_to(row, owner)):
            raise SessionRefused(
                "unknown_session",
                "No session called %r is stored on this deployment." % label,
            )
        opened = dict(metadata_of(row))
        opened.update(unseal(row.get("sealed"), self.key))
        return opened

    def delete(self, label: str, owner: Optional[Dict[str, Any]] = None) -> bool:
        """Remove one session, if it is this caller's to remove.

        False covers both "there is no such label" and "it is not yours", because
        the route answers 404 for both: whether another caller's session exists
        under a label is that caller's information. A session recorded before
        ownership existed belongs to no caller, so it is the admin view's alone
        and a caller cannot delete it either.
        """
        doc = self._load()
        row = doc["sessions"].get(str(label))
        if not row:
            return False
        if owner is not None and not _belongs_to(row, owner):
            return False
        doc["sessions"].pop(str(label))
        self._save(doc)
        return True


def require_sealed(store: "SessionStore", label: str, *,
                   program: Optional[str] = None, host: Optional[str] = None) -> Dict[str, Any]:
    """The session must exist, sealed, before the browser lease is released.

    Losing an account's session is the expensive mistake this guards: the browser
    was signed in, the lease was released, and the sealed material never existed,
    so the account had to be signed in again from nothing. A caller that is about
    to release a lease calls this first; if it raises, the lease stays open and
    the sign-in is still there to capture.
    """
    row = store.get(label)
    if not row:
        raise SessionRefused(
            "not_sealed",
            "No sealed session called %r exists yet. Capture the session before "
            "releasing the browser lease; a released lease takes the sign-in with it." % label,
        )
    verified = row.get("verified")
    if not isinstance(verified, dict) or verified.get("authenticated") is not True:
        raise SessionRefused(
            "unverified_session",
            "The session %r is stored but unverified: cookies coming back is not proof. "
            "Fetch a page only the account can see and record what it answered before "
            "this session is used." % label,
        )
    if program and row.get("program") not in (None, program):
        raise SessionRefused(
            "wrong_program",
            "The sealed session %r belongs to %s, not %s." % (label, row.get("program"), program),
        )
    if host and row.get("host") not in (None, host):
        raise SessionRefused(
            "wrong_host",
            "The sealed session %r belongs to %s, not %s." % (label, row.get("host"), host),
        )
    return row


# --------------------------------------------------------------- redaction
def secrets_of(session: Dict[str, Any]) -> List[str]:
    """Every string that must never be read back, longest first.

    The bare value, the pair as it would appear in a request, and the
    percent-encoded form are all covered, because a tool that echoes a header
    usually echoes the whole line.
    """
    from urllib.parse import quote

    found = set()
    for name, value in (session.get("cookies") or {}).items():
        for item in (value, "%s=%s" % (name, value), quote(str(value))):
            if item and len(item) >= 4:
                found.add(item)
    for name, value in (session.get("headers") or {}).items():
        parts = str(value).split()
        # "Bearer <token>": a tool that echoes the credential often echoes the
        # token alone, so the token is a secret in its own right.
        token = parts[-1] if len(parts) > 1 else ""
        for item in (value, "%s: %s" % (name, value), quote(str(value)), token):
            if item and len(item) >= 4:
                found.add(item)
    return sorted(found, key=len, reverse=True)


# The label, the program and the host are the user's own words about the
# session, not its secret: they are what identifies it in a record and they have
# to read back. They are held aside while the material is redacted, so a label
# that happens to contain a header value survives intact.
_KEEP_OPEN = "\x00keep:"
_KEEP_CLOSE = "\x00"


def keep_fields(session: Optional[Dict[str, Any]]) -> List[str]:
    """The session's own labels: readable, and never redacted."""
    if not isinstance(session, dict):
        return []
    out = []
    for key in ("label", "program", "host"):
        value = session.get(key)
        if isinstance(value, str) and value.strip():
            out.append(value)
    return sorted(set(out), key=len, reverse=True)


def scrub(text: Any, secrets: Iterable[str], keep: Iterable[str] = ()) -> Any:
    if not isinstance(text, str) or not text:
        return text
    out = text
    held = []
    for index, word in enumerate(sorted(set(keep or ()), key=len, reverse=True)):
        if not word or word not in out:
            continue
        token = "%s%d%s" % (_KEEP_OPEN, index, _KEEP_CLOSE)
        out = out.replace(word, token)
        held.append((token, word))
    for secret in sorted(set(secrets or ()), key=len, reverse=True):
        if secret and secret in out:
            out = out.replace(secret, REDACTED)
    for token, word in held:
        out = out.replace(token, word)
    return out


def scrub_document(value: Any, secrets: Iterable[str], keep: Iterable[str] = ()) -> Any:
    """The same redaction, through a whole result: strings anywhere in it."""
    secrets = list(secrets or ())
    keep = list(keep or ())
    if not secrets:
        return value
    if isinstance(value, str):
        return scrub(value, secrets, keep)
    if isinstance(value, list):
        return [scrub_document(item, secrets, keep) for item in value]
    if isinstance(value, dict):
        return {key: scrub_document(item, secrets, keep) for key, item in value.items()}
    return value


# ---------------------------------------------------------------- refusals
def authenticated_verdict(policy: Optional[str]) -> Dict[str, Any]:
    """What a policy says about testing that is not anonymous.

    A keyword reading, reported as one: the sentence it stood on is quoted so a
    refusal can be checked rather than trusted.
    """
    if not isinstance(policy, str) or not policy.strip():
        return {"status": "unknown", "sentence": None,
                "message": "No policy text to read."}
    sentences = [item.strip() for item in re.split(r"(?<=[.!?])\s+|\n+", policy) if item.strip()]
    for sentence in sentences:
        low = sentence.lower()
        prohibitions = [word for word in _PROHIBITIONS if word in low]
        if not prohibitions:
            continue
        if any(topic in low for topic in _AUTH_TOPICS):
            return {"status": "blocked", "sentence": sentence,
                    "message": "The program's policy says: %s" % sentence}
        if any(topic in low for topic in _MANUAL_TOPICS):
            return {"status": "blocked", "sentence": sentence,
                    "message": "The program's policy says: %s" % sentence}
    return {"status": "allowed", "sentence": None,
            "message": "The policy text does not prohibit authenticated testing."}


def check_use(session: Dict[str, Any], *, program: Optional[str], host: Optional[str],
              policy: Optional[str] = None, profile: Optional[Dict[str, Any]] = None,
              rules: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Whether this session may be used for this program and host.

    Raises SessionRefused with the reason. There is no fallback: a session for
    one program is not used on another, and a session for one host is not used
    on another host of the same program.
    """
    wanted = str(session.get("program") or "")
    if not program or engagements.normalise_program(program) != wanted:
        raise SessionRefused(
            "program_mismatch",
            "That session belongs to %s, so it cannot be used on %s."
            % (wanted or "no program", program or "no program"),
            {"session_program": wanted, "program": program},
        )
    try:
        # A run names its target the way the tool needs it - often a full URL -
        # so the host is extracted before it is compared. Comparing the raw
        # string refused every session whose run passed a URL, which is most of
        # them, and said the session belonged to a different host than it did.
        wanted_host = scope.normalise_host(scope.extract_host(str(host or "")))
    except Exception:  # noqa: BLE001 - a bad host is a refusal, not a crash
        raise SessionRefused("host_mismatch", "The target is not a host this session can be used on.")
    if wanted_host != str(session.get("host") or ""):
        raise SessionRefused(
            "host_mismatch",
            "That session belongs to %s, so it cannot be used on %s."
            % (session.get("host"), wanted_host),
            {"session_host": session.get("host"), "host": wanted_host},
        )
    verdict = program_rules.check(policy, None, program_rules.CLASS_AUTOMATED,
                                  rules=rules, profile=profile, handle=wanted)
    if verdict.get("status") == "blocked":
        raise SessionRefused(
            "program_prohibits",
            verdict.get("message") or "This program does not allow automated testing.",
            {"decided_by": verdict.get("decided_by"), "profile": verdict.get("profile")},
        )
    reading = authenticated_verdict(policy)
    if reading["status"] == "blocked":
        raise SessionRefused(
            "authenticated_prohibited", reading["message"],
            {"sentence": reading["sentence"], "decided_by": "rules"},
        )
    return {
        "label": session.get("label"),
        "program": wanted,
        "host": session.get("host"),
        "account_owned": bool(session.get("account_owned")),
        "automation_posture": verdict.get("status"),
        "automation_decided_by": verdict.get("decided_by"),
    }


# ------------------------------------------------- what a tool may receive
SESSION_ENV_COOKIE = "ARSENAL_SESSION_COOKIE"
SESSION_ENV_HEADERS = "ARSENAL_SESSION_HEADERS"


def script_reads_session(script_path: Optional[str]) -> bool:
    """Whether the tool's own script reads the session it would be given.

    A manifest claim is not a behaviour. A tool declared to take a session whose
    script never reads the variable would be marked as authenticated while it
    ran anonymous, which is the exact shape of wrong this app exists to avoid,
    so the script is read before the claim is believed.
    """
    if not script_path:
        return False
    try:
        with open(script_path, "r", encoding="utf-8", errors="replace") as handle:
            body = handle.read()
    except OSError:
        return False
    return SESSION_ENV_COOKIE in body or SESSION_ENV_HEADERS in body


def tool_accepts(tool: Optional[Dict[str, Any]], script_path: Optional[str] = None) -> bool:
    """Whether this tool can actually take session headers.

    Nothing is guessed: a tool that does not declare it, or whose script never
    reads what it would be handed, is marked as unable to use a session, so a
    run never looks authenticated when it was not.
    """
    if not isinstance(tool, dict):
        return False
    if not tool.get("session_headers"):
        return False
    if script_path is None:
        return True
    return script_reads_session(script_path)


def header_env(session: Dict[str, Any]) -> Dict[str, str]:
    """The material as environment for a tool that declared it takes it.

    Environment is passed to the child process only; it is never logged and the
    runner's result carries stdout and stderr, which are scrubbed.
    """
    cookies = "; ".join("%s=%s" % (name, value)
                        for name, value in (session.get("cookies") or {}).items())
    headers = "\n".join("%s: %s" % (name, value)
                        for name, value in (session.get("headers") or {}).items())
    env: Dict[str, str] = {}
    if cookies:
        env[SESSION_ENV_COOKIE] = cookies
    if headers:
        env[SESSION_ENV_HEADERS] = headers
    return env


def run_note(session: Optional[Dict[str, Any]], *, used: bool,
             reason: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """What a run records about a session: its label, and nothing usable."""
    if not session:
        return None
    note = {
        "label": session.get("label"),
        "program": session.get("program"),
        "host": session.get("host"),
        "account_owned": bool(session.get("account_owned")),
        "used": bool(used),
    }
    if reason:
        note["reason"] = reason
    return note
