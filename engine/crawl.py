# -*- coding: utf-8 -*-
"""An authenticated crawl: one account's own session, one host, and stated bounds.

Almost every finding that matters sits behind a login, and a point probe cannot reach it.
This module is the walk: it starts at one URL on the session's own host, follows the links
that page carries, and stops at a bound somebody stated. The rules come before the walk,
and each one is answered before a request is sent:

* **the session belongs to the account's owner and to one program** - unverified, not the
  user's own account, or for another program or host is refused. `engine.sessions` already
  decides this and is asked, not re-implemented: a second reading of one rule is how two
  answers to one question happen.
* **the policy was read, and is fresh** - a policy nobody read, a profile whose quoted
  sentence is gone, a reading too old to stand on, a reading with no date and no re-read.
  A crawl outlives the request that made it, so it stands on a current reading and a
  person's parse of it, and a keyword match alone is enough to refuse and not enough to
  start.
* **the policy allows it** - automated testing, and authenticated testing, each with the
  sentence that refuses it. A crawl is both, so both gates are asked, and a policy that
  does not state either is `automation_not_stated` rather than a permission.
* **the scope was read, and the seed is inside it** - `scope_unknown` and
  `seed_out_of_scope` are different claims, and only the second is evidence about the
  program.
* **the bounds were stated** - there is no default page budget here. A number this app
  picked would be this app's appetite sent under the program's name, which is the failure
  `engine.estate` already refuses for a single run.
* **the policy states a rate** - the crawl paces itself with the one number
  `engine.estate` already computes, and a program whose policy states none does not start.

The walk is read-only. It sends GET, or HEAD when a caller asks for it, and nothing else:
no form is submitted, no state-changing path is requested, no sign-in is attempted, no
second credential is tried, and a challenge is a stop rather than a puzzle. A crawl that
logged itself out of the account it was given has cost more than it found.

The rule that outranks the feature: **the material never enters anything durable.** The
plan carries the session's label, its program, its host and the proof a reader can check;
the record carries a digest of each page and never the page, and a count of what it did not
fetch and never a guess at it. Every record is scrubbed with
`engine.sessions.scrub_document`, then checked: a record that still holds a cookie value is
refused rather than returned.

Nothing here guesses a path. The seed is given, and every other URL comes from a link or a
redirect on a page already fetched. A crawl that invented `/admin` would be a scanner
wearing a crawler's name. What it finds on the way is evidence and not permission: a host
seen in a link is recorded as discovered, and it never widens the scope it was given.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import time
import urllib.error
import urllib.request
from collections import deque
from typing import Any, Callable, Deque, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urldefrag, urljoin, urlsplit, urlunsplit

from . import contract, estate, hostmatch, scope, sessions

READER = "crawl/1"

# Two states and a third that is neither: `ready` is a walk this module will make,
# `refused` is a party saying no, `not_ready` is something nobody established yet. A
# refusal listed beside a silence reads like the reason, so a plan carries one kind.
READY = "ready"
REFUSED = "refused"
NOT_READY = "not_ready"
STATES = (READY, REFUSED, NOT_READY)

KIND_REFUSAL = "refusal"
KIND_SILENCE = "silence"

NO_SESSION = "no_session"
SESSION_UNVERIFIED = "session_unverified"
SESSION_NOT_OWNED = "session_not_owned"
SESSION_UNATTRIBUTED = "session_unattributed"
SEED_NOT_HTTP = "seed_not_http"
SEED_NOT_RECORDABLE = "seed_not_recordable"
SEED_OFF_HOST = "seed_off_host"
POLICY_NOT_HELD = "policy_not_held"
POLICY_CHANGED = "policy_changed"
POLICY_STALE = "policy_stale"
POLICY_UNDATED = "policy_undated"
NO_PROFILE = "no_profile"
PROGRAM_PROHIBITS = "program_prohibits"
AUTHENTICATED_PROHIBITED = "authenticated_prohibited"
AUTOMATION_NOT_STATED = "automation_not_stated"
SCOPE_UNKNOWN = "scope_unknown"
SCOPE_PATH_UNSUPPORTED = "scope_path_unsupported"
SEED_OUT_OF_SCOPE = "seed_out_of_scope"
BOUNDS_NOT_STATED = "bounds_not_stated"
BOUNDS_OVER_CEILING = "bounds_over_ceiling"
RATE_NOT_STATED = "rate_not_stated"

KINDS = {
    NO_SESSION: KIND_SILENCE,
    SESSION_UNVERIFIED: KIND_REFUSAL,
    SESSION_NOT_OWNED: KIND_REFUSAL,
    SESSION_UNATTRIBUTED: KIND_REFUSAL,
    SEED_NOT_HTTP: KIND_REFUSAL,
    SEED_NOT_RECORDABLE: KIND_REFUSAL,
    SEED_OFF_HOST: KIND_REFUSAL,
    POLICY_NOT_HELD: KIND_SILENCE,
    POLICY_CHANGED: KIND_REFUSAL,
    POLICY_STALE: KIND_REFUSAL,
    POLICY_UNDATED: KIND_REFUSAL,
    NO_PROFILE: KIND_SILENCE,
    PROGRAM_PROHIBITS: KIND_REFUSAL,
    AUTHENTICATED_PROHIBITED: KIND_REFUSAL,
    AUTOMATION_NOT_STATED: KIND_SILENCE,
    SCOPE_UNKNOWN: KIND_SILENCE,
    SCOPE_PATH_UNSUPPORTED: KIND_REFUSAL,
    SEED_OUT_OF_SCOPE: KIND_REFUSAL,
    BOUNDS_NOT_STATED: KIND_SILENCE,
    BOUNDS_OVER_CEILING: KIND_REFUSAL,
    RATE_NOT_STATED: KIND_SILENCE,
}

# The freshness states a crawl may stand on, read from the same reader a step and a
# schedule stop on. `expired`, `changed` and an undated profile with no re-read stop it.
FRESH_STATES = ("fresh", "reread", "current_by_construction")

# Why a URL found on a page was not fetched. Each is a different claim, and none of them
# is silence: a page the crawl did not open is named, with the reason, so the record
# cannot read as "there was nothing there".
OFF_HOST = "off_host"
OUT_OF_SCOPE = "out_of_scope"
STATE_CHANGING_PATH = "state_changing_path"
DEPTH_BUDGET = "depth_budget"
REQUEST_BUDGET = "request_budget"
ALREADY_SEEN = "already_seen"
NOT_HTTP = "not_http"
ORIGIN_UNREADABLE = "origin_unreadable"

# Why a walk stopped before its frontier ran out. A stop is a named state: a session that
# has expired, a rate the program set, a challenge this module does not answer. None of
# them is retried here, and none of them is reported as a page.
SESSION_EXPIRED = "session_expired"
RATE_LIMITED = "rate_limited"
CHALLENGE_REQUIRED = "challenge_required"
REDIRECT_TO_SIGN_IN = "redirect_to_sign_in"
FETCH_FAILED = "fetch_failed"

STOP_REASONS = (SESSION_EXPIRED, RATE_LIMITED, CHALLENGE_REQUIRED,
                REDIRECT_TO_SIGN_IN, FETCH_FAILED)

# The one method a walk sends unless the caller asks for the other permitted one. The set
# is closed: a crawl cannot be widened into a scan by passing a verb.
GET = "GET"
HEAD = "HEAD"
METHODS = (GET, HEAD)

# The ceilings on the caller's own numbers. They are not a budget this module hands out;
# they refuse, so a typed extra zero cannot become thousands of requests under a program's
# name. The caller states its bound inside them or the crawl does not start.
MAX_REQUESTS_CEILING = 500
MAX_DEPTH_CEILING = 8

# What a walk will not request. A GET that ends a session, resets a password or moves money
# is a state change wearing a link's clothes, and a crawl that follows one logs itself out
# of the account it was given or spends something the user did not agree to. This is a
# reading of the URL and the module says so: a reason to skip, never a claim that the URL
# was safe to have followed.
STATE_CHANGING_WORDS = frozenset({
    "logout", "log-out", "log_out", "signout", "sign-out", "sign_out",
    "delete", "remove", "revoke", "unsubscribe", "destroy", "deactivate",
    "disable", "terminate", "purchase", "checkout", "payment", "transfer",
    "withdraw", "approve", "reject", "reset", "forgot", "password", "passwd",
    "recover", "delete-account", "close-account",
})

# A path segment that means the session is not signed in, or not signed in far enough. A
# redirect here is a stop: following it lands on a page that answers 200 to everybody, and
# answering a challenge is not something a crawl does.
SIGN_IN_SEGMENTS = frozenset({"login", "log-in", "signin", "sign-in", "sso", "session",
                              "authenticate", "auth"})
CHALLENGE_SEGMENTS = frozenset({"mfa", "2fa", "otp", "captcha", "challenge", "verify-otp"})

# A page's body is not kept. A digest is enough to say two walks saw the same bytes, and a
# body is where a page echoes the cookie it was sent.
MAX_BODY_BYTES = 256 * 1024
MAX_LINKS_PER_PAGE = 400
MAX_TITLE = 200
MAX_NOT_FETCHED_KEPT = 20

# What a record keeps and for how long. The declaration is carried with every record; the
# deletion itself belongs to whoever holds the store, and this module says so rather than
# implying a timer it does not run.
RETENTION_DAYS = 30
RETENTION_NOTE = (
    "A crawl record keeps URLs, statuses, a digest and a content type, and is kept for "
    "%d days from the walk. Nothing in it is a page's body, a cookie, a header or a "
    "credential." % RETENTION_DAYS
)

FETCH_TIMEOUT_SECONDS = 10.0

_HREF_RE = re.compile(r"""(?is)\bhref\s*=\s*["']([^"']{1,2048})["']""")
_FORM_RE = re.compile(r"(?is)<form\b([^>]*)>")
_ACTION_RE = re.compile(r"""(?is)\baction\s*=\s*["']([^"']{0,2048})["']""")
_TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")
_SPACE_RE = re.compile(r"\s+")

# What a record is not allowed to keep even when a page hands it over: an address, and a
# run of digits long enough to be an account, a card or a phone number. A name in prose is
# not something this module can find, and the document says so.
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_LONG_DIGITS_RE = re.compile(r"\b\d{7,}\b")


class CrawlError(RuntimeError):
    """A crawl that could not be made, with the code a caller can act on."""

    def __init__(self, code: str = "crawl_failed", message: str = ""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


class CrawlRefused(Exception):
    """This crawl will not run, and the reason says why."""

    def __init__(self, reason: str, message: str, detail: Optional[Dict[str, Any]] = None):
        super().__init__(message)
        self.reason = reason
        self.message = message
        self.detail = detail or {}

    def as_dict(self) -> Dict[str, Any]:
        return {"reason": self.reason, "message": self.message, **self.detail}


# ------------------------------------------------------------------ addresses
def _now(now: Any = None) -> str:
    if isinstance(now, str) and now.strip():
        return now.strip()
    return contract.isoformat(now or contract.utc_now())


ORIGIN_PORTS = {"http": 80, "https": 443}


def _canonical_host(raw: str) -> Optional[str]:
    """One host, one spelling: lower case, no trailing dot, IDNA, a canonical address.

    None for a host that is not a name. A numeric form that is not a valid address
    (`2130706433`, `0x7f000001`, `0177.0.0.1`) and a host carrying a percent sign are
    spellings a reader cannot check against a scope entry, so they are refused rather than
    normalised into something that only looks in scope.
    """
    host = (raw or "").strip().lower().rstrip(".")
    if not host:
        return None
    if "%" in host:
        return None
    original = host
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except (UnicodeError, UnicodeDecodeError):
        return None
    if not original.isascii():
        # The encoding has to give back the name it was handed. A fold that changes the
        # spelling - faß to fass is the one that matters - is refused rather than allowed to
        # land a request on a host the scope never named.
        try:
            back = ascii_host.encode("ascii").decode("idna")
        except (UnicodeError, UnicodeDecodeError):
            return None
        if back != original:
            return None
    host = ascii_host
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if _looks_like_a_number(host):
        return None
    return host


def _looks_like_a_number(host: str) -> bool:
    if host.startswith(("0x", "-0x", "+0x")):
        return True
    labels = [label for label in host.split(".") if label]
    return bool(labels) and all(label.isdigit() for label in labels)


def _host_of(url: str) -> Optional[str]:
    try:
        parts = urlsplit(str(url or "").strip())
        if parts.scheme not in ORIGIN_PORTS or not parts.hostname:
            return None
        return _canonical_host(parts.hostname)
    except Exception:  # noqa: BLE001 - a URL nobody can read has no host
        return None


def _origin_of(url: str) -> Optional[Tuple[str, str, int]]:
    """The origin a request would go to: scheme, host and effective port.

    One recorded meaning for each of the three - the scheme in lower case, the host through
    `_canonical_host`, and the port the request would actually reach, which is the written
    one or 80 and 443 when it is left out. None when the URL cannot be read as an origin: a
    scheme a crawl does not send, no host, a userinfo part, a host `_canonical_host`
    refuses, or a port no request can go to.
    """
    text = str(url or "").strip()
    if not text:
        return None
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    scheme = (parts.scheme or "").lower()
    if scheme not in ORIGIN_PORTS or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    host = _canonical_host(parts.hostname)
    if host is None:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if port is None:
        port = ORIGIN_PORTS[scheme]
    if not 0 < port < 65536:
        return None
    return scheme, host, port


def _origin_text(origin: Optional[Tuple[str, str, int]]) -> str:
    """An origin as a reader sees it: scheme, host, port. Never a URL with a path."""
    if not origin:
        return "an origin this module cannot read"
    scheme, host, port = origin
    return "%s://%s:%d" % (scheme, host, port)


def _in_scope(assets: Sequence[Mapping[str, str]], url: str,
              seed_origin: Optional[Tuple[str, str, int]]) -> Tuple[bool, Optional[str]]:
    """Whether this URL's origin is one the asset list authorises, and why not.

    An asset written as a URL authorises that origin and only that origin: its own scheme,
    host and port. An asset written as a bare host, a wildcard or a network authorises that
    host inside the seed's origin, because a name says nothing about a scheme or a port and
    the seed is the origin the caller stated. A path is not constrained: this model cannot
    express a path scope, and a program whose scope is path-restricted is not walked until
    it can.
    """
    origin = _origin_of(url)
    if origin is None:
        return False, ORIGIN_UNREADABLE
    scheme, host, port = origin
    for asset in assets or ():
        value = str(asset.get("value") or "")
        kind = str(asset.get("kind") or "")
        stated = asset.get("origin")
        if stated is not None:
            if tuple(stated) != origin:
                continue
        elif seed_origin is not None and (scheme, port) != (seed_origin[0], seed_origin[2]):
            continue
        try:
            if hostmatch.matches_parsed(kind, value, host):
                return True, None
        except Exception:  # noqa: BLE001 - an entry the matcher cannot read matches nothing
            continue
    return False, OUT_OF_SCOPE


def _normalise_url(url: Any, base: Optional[str] = None) -> Optional[str]:
    """One URL as it is compared and fetched: absolute, no fragment, no default port.

    A fragment is never sent to a server, so two links that differ only after `#` are one
    request; the query is kept, because a page's parameters are part of what is asked.
    """
    text = str(url or "").strip()
    if not text:
        return None
    if base:
        try:
            text = urljoin(base, text)
        except ValueError:
            return None
    text, _ = urldefrag(text)
    try:
        parts = urlsplit(text)
    except ValueError:
        return None
    if parts.scheme not in ORIGIN_PORTS or not parts.hostname:
        return None
    if parts.username is not None or parts.password is not None:
        return None
    host = _canonical_host(parts.hostname)
    if host is None:
        return None
    try:
        port = parts.port
    except ValueError:
        return None          # a port that is not a number, such as an encoded one
    netloc = host
    if port and not ((parts.scheme == "http" and port == 80)
                     or (parts.scheme == "https" and port == 443)):
        netloc = "%s:%d" % (host, port)
    path = parts.path or "/"
    return urlunsplit((parts.scheme, netloc, path, parts.query, ""))


def _url_key(url: str) -> str:
    """Two spellings of one page are one page, and the key is a digest.

    The comparison is made on a hash of the normalised URL rather than on its text, so a
    URL carrying a credential in its query is told apart from another without that value
    being the thing two rows are matched by.
    """
    normalised = _normalise_url(url) or str(url or "")
    parts = urlsplit(normalised)
    canonical = urlunsplit((parts.scheme.lower(), parts.netloc.lower(), parts.path or "/",
                            parts.query, ""))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _segments(url: str) -> List[str]:
    try:
        parts = urlsplit(str(url or ""))
    except ValueError:
        return []
    out = []
    for segment in (parts.path or "").split("/"):
        segment = segment.strip().lower()
        if segment:
            out.append(segment)
            if "." in segment:
                out.append(segment.rsplit(".", 1)[0])
    return out


def _query_words(url: str) -> List[str]:
    try:
        query = urlsplit(str(url or "")).query
    except ValueError:
        return []
    out = []
    for chunk in str(query or "").split("&"):
        if not chunk:
            continue
        name, _, value = chunk.partition("=")
        out.extend([name.strip().lower(), value.strip().lower()])
    return out


def _state_changing(url: str) -> Optional[str]:
    """The word in this URL that says it changes state, or None."""
    for word in _segments(url) + _query_words(url):
        if word in STATE_CHANGING_WORDS:
            return word
    return None


def _sign_in_path(url: str) -> Optional[str]:
    for segment in _segments(url):
        if segment in SIGN_IN_SEGMENTS:
            return segment
    return None


def _challenge_path(url: str) -> Optional[str]:
    for segment in _segments(url):
        if segment in CHALLENGE_SEGMENTS:
            return segment
    return None


def personal_free(value: Any) -> Any:
    """A recorded string with an address and a long number run taken out of it.

    Applied to what a record keeps: a URL, a title, a redirect target. It is a filter on
    shapes, not an understanding of a page: a name in prose survives it, and the document
    says so rather than claiming the record is free of personal data.
    """
    if not isinstance(value, str) or not value:
        return value
    out = _EMAIL_RE.sub(sessions.REDACTED, value)
    return _LONG_DIGITS_RE.sub(sessions.REDACTED, out)


# A parameter whose value is a credential wherever a URL is recorded. The names are
# matched case-insensitively, and a name that contains one of SECRET_NAME_PARTS is treated
# the same way, so `X-Api-Key` and `refreshToken` are caught without being listed one by
# one. This is a reading of the name, and the document says so: a credential under a name
# that says nothing (`?q=`) is caught only when the value itself looks like one.
SECRET_PARAM_NAMES = frozenset({
    "token", "access_token", "refresh_token", "id_token", "api_key", "apikey", "key",
    "secret", "client_secret", "sig", "signature", "session", "sessionid", "auth",
    "authorization", "password", "passwd", "code", "state", "otp", "jwt",
})
SECRET_NAME_PARTS = ("token", "secret", "password", "signature")

# Above the names: a value shaped like a JWT is a credential whatever its parameter is
# called. Three base64url runs separated by dots, the first one a JSON header, which is
# why it starts `eyJ`.
_JWT_RE = re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}(?![A-Za-z0-9_-])")


def _names_a_secret(name: Any) -> bool:
    """Whether this parameter's name says its value is a credential."""
    low = str(name or "").strip().lower()
    if not low:
        return False
    if low in SECRET_PARAM_NAMES:
        return True
    return any(part in low for part in SECRET_NAME_PARTS)


def _redact_query(query: Any) -> str:
    """A query with every secret-shaped value replaced and everything else left alone."""
    text = str(query or "")
    if not text:
        return text
    kept = []
    for chunk in text.split("&"):
        if not chunk:
            continue
        name, separator, _value = chunk.partition("=")
        if separator and _names_a_secret(name):
            kept.append("%s=%s" % (name, sessions.REDACTED))
        else:
            kept.append(chunk)
    return "&".join(kept)


def _recordable(url: Any) -> bool:
    """Whether this URL is the same before and after it is recorded.

    A plan is a record, and the crawl asks for the seed the plan carries: a seed that
    recording would change would be requested in its changed form, so it is refused by
    name rather than sent wrong.
    """
    return record_url(url) == url


def record_url(value: Any) -> Any:
    """A URL as a record keeps it: no fragment, no secret-shaped value, no JWT.

    The request goes out with the URL as it was found; this is the form that is printed,
    recorded and compared. The fragment is dropped because it is never sent, a value whose
    parameter name says it carries a credential is replaced, and a value shaped like a JWT
    is replaced whatever its name. What is left is filtered for an address and a long run
    of digits, the same way a title is.
    """
    if not isinstance(value, str) or not value:
        return value
    text, _ = urldefrag(value)
    try:
        parts = urlsplit(text)
    except ValueError:
        return personal_free(text)
    rebuilt = urlunsplit((parts.scheme, parts.netloc, parts.path,
                          _redact_query(parts.query), ""))
    return personal_free(_JWT_RE.sub(sessions.REDACTED, rebuilt))


def _path_scoped_assets(assets: Optional[Sequence[Any]]) -> List[str]:
    """The asset entries that name more than an origin: a path, a query or a fragment.

    A crawl authorises an origin, not a path. An entry written as `https://host/admin` read
    as "the whole host" would be a scope widened by the entry that was meant to narrow it,
    which is the shape of a bypass; this module refuses it by name instead of guessing.
    """
    out: List[str] = []
    for entry in list(assets or ()):
        text = str(entry or "").strip()
        if "://" not in text:
            continue
        try:
            parts = urlsplit(text)
        except ValueError:
            out.append(text)
            continue
        if (parts.path or "") not in ("", "/") or parts.query or parts.fragment:
            out.append(text)
    return out


def _assets_of(assets: Optional[Sequence[Any]]) -> Optional[List[Dict[str, Any]]]:
    """The asset list as the plan carries it: labels, never a secret, never a guess.

    None and an empty list stay different. None is "no scope was read"; an empty list is
    "the scope was read and nothing in it may be touched".

    An entry written as a URL carries its own origin and authorises that origin and no
    other; the host matcher still runs on its host, so a URL entry cannot authorise more
    hosts than the host it names. An entry written as a bare host, a wildcard or a network
    carries no origin of its own and inherits the seed's scheme and port.
    """
    if assets is None:
        return None
    out: List[Dict[str, Any]] = []
    for entry in list(assets):
        text = str(entry or "").strip()
        if "://" in text:
            origin = _origin_of(text)
            if origin is None:
                continue
            kind, value, _port = hostmatch.parse(origin[1])
            out.append({"kind": kind, "value": value, "label": text, "origin": origin})
            continue
        for asset in scope.parse_assets([entry]):
            out.append({"kind": asset.kind, "value": asset.value, "label": asset.label,
                        "origin": None})
    return out


def _automation(read: Any) -> Dict[str, Any]:
    """What the policy says about automated testing, in the gate's own vocabulary."""
    try:
        verdict = read.verdict() or {}
    except Exception:  # noqa: BLE001 - a gate that cannot answer is no answer
        verdict = {}
    return {
        "status": str(verdict.get("status") or "unknown"),
        "quote": verdict.get("quote"),
        "message": verdict.get("message"),
        "decided_by": verdict.get("decided_by"),
    }


# ---------------------------------------------------------------------- plan
def _refusal(reason: str, message: str, detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {"reason": reason, "kind": KINDS.get(reason, KIND_REFUSAL),
            "message": message, "detail": detail or {}}


def plan(*, session: Optional[Mapping[str, Any]], seed: Any,
         read: Any = None, assets: Optional[Sequence[Any]] = None,
         max_requests: Any = None, max_depth: Any = None,
         now: Any = None) -> Dict[str, Any]:
    """What this crawl would be, and why it will not be made when it will not.

    Nothing here sends a request or reads a policy: the caller hands in the session, the
    one `engine.policy_read.PolicyRead` it already holds and the asset list the scope
    lookup returned, so the crawl cannot cost a second read and cannot disagree with the
    gate that let a step through.
    """
    reasons: List[Dict[str, Any]] = []
    seed_url = _normalise_url(seed)
    host = _host_of(seed_url) if seed_url else None
    program = None
    session_meta = None

    if not isinstance(session, Mapping) or not session.get("host"):
        reasons.append(_refusal(
            NO_SESSION,
            "A crawl is the walk behind one account's login, so it carries a session. An "
            "anonymous crawl is a different plan and this one does not become it: without a "
            "session the app already has point probes.",
        ))
    else:
        program = str(session.get("program") or "") or None
        session_meta = sessions.metadata_of(dict(session))
        # The stored time is when the session was sealed, not when the account was
        # captured, and nothing here records that second time: the plan says both.
        session_meta["sealed_at"] = session_meta.pop("created_at", None)
        session_meta["age"] = {
            "known": False,
            "note": ("The time this account was captured is not recorded, so the age of the "
                     "session is unknown. sealed_at is when the session was stored."),
        }
        verified = session.get("verified") if isinstance(session.get("verified"), Mapping) else {}
        if verified.get("authenticated") is not True:
            reasons.append(_refusal(
                SESSION_UNVERIFIED,
                "The session %r is stored but unverified: cookies coming back is not proof. "
                "Fetch a page only the account can see and record what it answered before a "
                "crawl carries it." % session.get("label"),
                {"label": session.get("label")},
            ))
        if not session.get("account_owned"):
            reasons.append(_refusal(
                SESSION_NOT_OWNED,
                "A session is only for an account the user owns. This one does not say so, and "
                "a crawl would walk somebody else's account under this app's name.",
                {"label": session.get("label")},
            ))
        if not session.get("owner"):
            reasons.append(_refusal(
                SESSION_UNATTRIBUTED,
                "A crawl walks an account, so the session it carries says whose account it is. "
                "This one carries no owner: an unclaimed session is not walked on somebody's "
                "account, and the owner is what makes the walk answerable to a person.",
                {"label": session.get("label")},
            ))

    if seed_url is None:
        reasons.append(_refusal(
            SEED_NOT_HTTP,
            "The seed must be an http or https URL: a crawl starts at a page.",
            {"seed": str(seed or "")},
        ))
    elif not _recordable(seed_url):
        reasons.append(_refusal(
            SEED_NOT_RECORDABLE,
            "This seed cannot be recorded without changing it: it carries a secret-shaped "
            "parameter value, a value shaped like a JWT, an address or a long run of digits. "
            "The plan is a record and the crawl asks for the seed the plan carries, so a seed "
            "that redaction would rewrite is refused by name instead of sent rewritten.",
            {"seed": record_url(seed_url)},
        ))
    elif session_meta is not None and host != str(session_meta.get("host") or ""):
        reasons.append(_refusal(
            SEED_OFF_HOST,
            "The seed is on %s, and the session belongs to %s. A crawl does not walk a host "
            "its session cannot be used on." % (host, session_meta.get("host")),
            {"seed_host": host, "session_host": session_meta.get("host")},
        ))

    # The policy, by name, before anything is sent: the same freshness states a step and a
    # schedule stop on, read through the one parse this plan stands on.
    text = str(getattr(read, "text", None) or "") if read is not None else ""
    profile = getattr(read, "profile", None) if read is not None else None
    freshness = read.profile_freshness() if read is not None else {}
    state = str((freshness or {}).get("state") or "")
    if read is None or not text.strip():
        reasons.append(_refusal(
            POLICY_NOT_HELD,
            "No policy text was read for this program, so no sentence of its policy can be "
            "quoted as allowing a crawl.",
            {"program": program},
        ))
    else:
        if profile is not None:
            if state == "changed":
                reasons.append(_refusal(POLICY_CHANGED, str(freshness.get("note") or
                                                            "The policy changed since the profile was read.")))
            elif state == "expired":
                reasons.append(_refusal(POLICY_STALE, str(freshness.get("note") or
                                                          "The profile is too old to stand on and the policy was not re-read.")))
            elif state not in FRESH_STATES:
                reasons.append(_refusal(POLICY_UNDATED, str(freshness.get("note") or
                                                            "The reading carries no date it was read and was not re-read.")))
        else:
            reasons.append(_refusal(
                NO_PROFILE,
                "Nobody has profiled this program. A crawl is a decision about a program's "
                "rules, so it stands on a person's reading of the policy and not on a "
                "keyword match.",
                {"program": program},
            ))
        automation = _automation(read)
        if automation["status"] == "blocked":
            reasons.append(_refusal(PROGRAM_PROHIBITS,
                                    str(automation.get("message") or
                                        "The policy forbids automated testing."),
                                    {"quote": automation.get("quote"),
                                     "decided_by": automation.get("decided_by")}))
        elif automation["status"] != "allowed":
            reasons.append(_refusal(
                AUTOMATION_NOT_STATED,
                "The policy was read and does not state whether automated testing may run, so "
                "there is no permission to crawl on.",
                {"status": automation["status"], "quote": automation.get("quote")},
            ))

    if session_meta is not None and not reasons:
        try:
            sessions.check_use(dict(session), program=program, host=host,
                               policy=text or None,
                               profile=dict(profile) if profile else None,
                               rules=getattr(read, "rules", None))
        except sessions.SessionRefused as refused:
            code = {
                "host_mismatch": SEED_OFF_HOST,
                "program_prohibits": PROGRAM_PROHIBITS,
                "authenticated_prohibited": AUTHENTICATED_PROHIBITED,
            }.get(refused.reason, AUTHENTICATED_PROHIBITED)
            reasons.append(_refusal(code, refused.message, refused.detail))

    path_scoped = _path_scoped_assets(assets)
    if not reasons and path_scoped:
        reasons.append(_refusal(
            SCOPE_PATH_UNSUPPORTED,
            "This crawl authorises an origin, not a path: %s names a path, a query or a "
            "fragment. Reading that entry as the whole host would widen the scope it was "
            "written to narrow, so the plan stops here rather than guess."
            % ", ".join(path_scoped),
            {"assets": path_scoped},
        ))

    known_assets = _assets_of(assets)
    if not reasons:
        if known_assets is None:
            reasons.append(_refusal(
                SCOPE_UNKNOWN,
                "No asset list was read for %s, so no host is authorised and a crawl has "
                "nothing to walk. An unknown scope is not an empty one." % (program or "this program"),
                {"program": program},
            ))
        else:
            seed_origin = _origin_of(str(seed_url))
            allowed, why = _in_scope(known_assets, str(seed_url), seed_origin)
            if not allowed:
                reasons.append(_refusal(
                    SEED_OUT_OF_SCOPE,
                    "%s is not an origin %s lists, so it is not crawled. An asset authorises "
                    "a scheme, a host and a port, and a path scope cannot be expressed here."
                    % (_origin_text(seed_origin), program or "this program"),
                    {"host": host, "program": program, "reason": why,
                     "origin": _origin_text(seed_origin)},
                ))

    bounds: Dict[str, Any] = {}
    if not reasons:
        stated = []
        for name, value, ceiling in (("max_requests", max_requests, MAX_REQUESTS_CEILING),
                                     ("max_depth", max_depth, MAX_DEPTH_CEILING)):
            try:
                number = int(value) if value is not None else None
            except (TypeError, ValueError):
                number = None
            if number is None or number < 0 or (name == "max_requests" and number < 1):
                stated.append(name)
                continue
            if number > ceiling:
                reasons.append(_refusal(
                    BOUNDS_OVER_CEILING,
                    "%s is %d, and this module refuses more than %d. The ceiling exists so a "
                    "typed extra zero cannot become thousands of requests sent under a "
                    "program's name." % (name, number, ceiling),
                    {"bound": name, "stated": number, "ceiling": ceiling},
                ))
                continue
            bounds[name] = number
        if stated:
            reasons.append(_refusal(
                BOUNDS_NOT_STATED,
                "This crawl carries no default budget: %s has to be stated by the caller. A "
                "number this app picked would be this app's appetite sent under the program's "
                "name." % " and ".join(stated),
                {"missing": stated},
            ))

    pace: Dict[str, Any] = {}
    if not reasons:
        pace = estate.rate_for(dict(profile) if profile else None, bounds["max_requests"])
        if pace.get("problems"):
            reasons.append(_refusal(
                RATE_NOT_STATED,
                "The program's profile states no request rate, so this crawl has no number to "
                "pace itself by and does not start.",
                {"quote": pace.get("quote")},
            ))

    refusals = [item for item in reasons if item["kind"] == KIND_REFUSAL]
    kept = refusals or reasons
    if refusals:
        state_name = REFUSED
    elif kept:
        state_name = NOT_READY
    else:
        state_name = READY

    asset_label = None
    if known_assets and host:
        for asset in known_assets:
            if hostmatch.matches_parsed(asset["kind"], asset["value"], host):
                asset_label = asset
                break

    out: Dict[str, Any] = {
        "reader": READER,
        "state": state_name,
        "reasons": [item["reason"] for item in kept],
        "refusals": kept,
        "program": program,
        "host": host,
        "seed": {"url": record_url(seed_url), "host": host} if seed_url else None,
        "session": session_meta,
        "policy": {
            "read": read is not None,
            "version": (read.version() if read is not None and hasattr(read, "version") else None),
            "freshness": freshness or {},
            "snapshot": (read.snapshot() if read is not None and hasattr(read, "snapshot") else None),
        },
        "bounds": bounds,
        "scope": {"assets_known": known_assets is not None,
                  "asset": asset_label, "assets": known_assets or []},
        "pace": pace,
        "retention": {"days": RETENTION_DAYS, "note": RETENTION_NOTE},
        "at": _now(now),
    }
    out["plan_id"] = _plan_id(out)
    return out


def _plan_id(plan_doc: Mapping[str, Any]) -> str:
    """A plan's own id: the same decisions under a different number are a different plan."""
    seed = plan_doc.get("seed") or {}
    scope_row = plan_doc.get("scope") or {}
    asset = scope_row.get("asset") or {}
    material = {
        "seed": _url_key(str(seed.get("url") or "")),
        "host": plan_doc.get("host"),
        "program": plan_doc.get("program"),
        "asset": [asset.get("kind"), asset.get("value")],
        "bounds": plan_doc.get("bounds") or {},
        "policy": ((plan_doc.get("policy") or {}).get("version") or {}).get("sha256"),
    }
    return hashlib.sha256(json.dumps(material, sort_keys=True).encode("utf-8")).hexdigest()[:32]


# ----------------------------------------------------------------------- run
def request_headers(session: Mapping[str, Any]) -> Dict[str, str]:
    """The material as request headers, for the one host it belongs to."""
    headers: Dict[str, str] = {}
    for name, value in (session.get("headers") or {}).items():
        headers[str(name)] = str(value)
    cookies = "; ".join("%s=%s" % (name, value)
                        for name, value in (session.get("cookies") or {}).items())
    if cookies and not any(name.lower() == "cookie" for name in headers):
        headers["Cookie"] = cookies
    return headers


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


def _http_fetch(url: str, headers: Mapping[str, str], method: str = GET,
                timeout: float = FETCH_TIMEOUT_SECONDS):
    """One request that never follows a redirect. Returns (status, headers, text).

    A redirect is not an answer: following it would hide which host answered and would
    carry the material to wherever the Location pointed. The walk records the redirect and
    decides about its target itself, where the host and the scope are checked.
    """
    request = urllib.request.Request(url, headers=dict(headers), method=method)
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(request, timeout=timeout) as response:
            status = int(getattr(response, "status", 0) or response.getcode() or 0)
            raw = response.read(MAX_BODY_BYTES) if method != HEAD else b""
            found = {str(k).lower(): str(v) for k, v in response.headers.items()}
    except urllib.error.HTTPError as exc:
        status = int(exc.code)
        try:
            raw = exc.read(MAX_BODY_BYTES) if method != HEAD else b""
        except Exception:  # noqa: BLE001 - a refused page has no body we need
            raw = b""
        found = {str(k).lower(): str(v) for k, v in (exc.headers or {}).items()}
    except Exception as exc:  # noqa: BLE001 - a fetch that failed is a page not reached
        raise CrawlError(FETCH_FAILED, "The page could not be fetched (%s)."
                         % exc.__class__.__name__)
    return status, found, raw.decode("utf-8", "replace")


def _title(text: str) -> Optional[str]:
    found = _TITLE_RE.search(text or "")
    if not found:
        return None
    title = _SPACE_RE.sub(" ", found.group(1)).strip()
    return personal_free(title[:MAX_TITLE]) or None


def _absolute_href(raw: str, base: str) -> Optional[str]:
    """A link a crawl would have to read, kept as written so the record can name it.

    A userinfo part, a percent-encoded host or a numeric host that is not an address has no
    origin, so it is never fetched; it is kept here only so the walk can say it saw the link
    and why it did not open it.
    """
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        joined = urljoin(base, text)
        scheme = (urlsplit(joined).scheme or "").lower()
    except ValueError:
        return None
    return joined if scheme in ORIGIN_PORTS else None


def _links(text: str, base: str) -> List[str]:
    out: List[str] = []
    seen = set()
    for raw in _HREF_RE.findall(text or ""):
        if raw.strip().lower().startswith(("javascript:", "mailto:", "tel:", "data:")):
            continue
        target = _normalise_url(raw, base)
        if not target:
            unreadable = _absolute_href(raw, base)
            if unreadable:
                out.append(unreadable)
            continue
        key = _url_key(target)
        if key in seen:
            continue
        seen.add(key)
        out.append(target)
    return out


def _form_actions(text: str, base: str) -> List[str]:
    """The forms a page carries, recorded and never submitted."""
    out = []
    for attributes in _FORM_RE.findall(text or ""):
        found = _ACTION_RE.search(attributes)
        raw = found.group(1) if found else ""
        out.append(record_url(_normalise_url(raw, base) if raw.strip()
                              else _normalise_url(base) or "") or "")
    return out


def run(plan: Mapping[str, Any], session: Mapping[str, Any], *,
        fetch: Optional[Callable[..., Tuple[int, Mapping[str, str], str]]] = None,
        sleep: Optional[Callable[[float], None]] = None,
        method: str = GET,
        now: Any = None) -> Dict[str, Any]:
    """Walk the plan, and record what was seen without recording what carried it.

    ``fetch`` is the one request this module makes; a caller that passes its own is how
    the walk is exercised without a network, and the material is applied here, in
    ``request_headers``, so a fetch implementation never sees a session object.
    """
    if not isinstance(plan, Mapping) or plan.get("state") != READY:
        raise CrawlRefused(
            "plan_not_ready",
            "This plan is %r, so there is no crawl to make. The plan's reasons name why."
            % (plan.get("state") if isinstance(plan, Mapping) else None),
            {"reasons": list(plan.get("reasons") or []) if isinstance(plan, Mapping) else []},
        )
    if not isinstance(session, Mapping) or not session.get("host"):
        raise CrawlRefused("no_session", "A crawl runs with the session it planned for.")
    if str(session.get("host")) != str(plan.get("host")) or \
            str(session.get("program") or "") != str(plan.get("program") or ""):
        raise CrawlRefused(
            "session_does_not_match_plan",
            "The session handed to this crawl is not the one the plan was made for: the plan "
            "authorises %s on %s." % (plan.get("program"), plan.get("host")),
            {"plan_host": plan.get("host"), "session_host": session.get("host")},
        )
    verb = str(method or GET).upper()
    if verb not in METHODS:
        raise CrawlRefused(
            "method_not_allowed",
            "%s is not a method a crawl sends. The set is closed to %s: a walk reads, and a "
            "verb passed in by a caller is not a way to widen it." % (verb, " and ".join(METHODS)),
            {"method": verb, "allowed": list(METHODS)},
        )

    bounds = dict(plan.get("bounds") or {})
    max_requests = int(bounds.get("max_requests") or 0)
    max_depth = int(bounds.get("max_depth") or 0)
    if max_requests < 1 or max_requests > MAX_REQUESTS_CEILING or max_depth > MAX_DEPTH_CEILING:
        raise CrawlRefused("bounds_out_of_range",
                           "The plan's bounds are outside what this module makes.")

    assets = (plan.get("scope") or {}).get("assets") or []
    seed_origin = _origin_of(str((plan.get("seed") or {}).get("url") or ""))
    interval = (plan.get("pace") or {}).get("interval_seconds")
    do_fetch = fetch or _http_fetch
    do_sleep = sleep or time.sleep
    headers = request_headers(session)
    at = _now(now)

    frontier: Deque[Tuple[str, int]] = deque([(str((plan.get("seed") or {}).get("url")), 0)])
    seen: set = set()
    pages: List[Dict[str, Any]] = []
    responses: List[Dict[str, Any]] = []
    redirects: List[Dict[str, Any]] = []
    skipped: List[Dict[str, Any]] = []
    not_fetched: List[Dict[str, Any]] = []
    discovered: set = set()
    sent = 0
    capped = False
    dropped = 0
    stop: Optional[Dict[str, Any]] = None

    while frontier:
        url, depth = frontier.popleft()
        if not url:
            continue
        key = _url_key(url)
        if key in seen:
            skipped.append({"url": record_url(url), "reason": ALREADY_SEEN})
            continue
        seen.add(key)
        if depth > max_depth:
            skipped.append({"url": record_url(url), "reason": DEPTH_BUDGET, "depth": depth})
            continue
        origin = _origin_of(url)
        if origin is None:
            skipped.append({"url": record_url(url), "reason": ORIGIN_UNREADABLE})
            continue
        if origin[1] != str(plan.get("host")):
            skipped.append({"url": record_url(url), "reason": OFF_HOST, "host": origin[1]})
            if origin[1]:
                discovered.add(str(origin[1]))
            continue
        allowed, why = _in_scope(assets, url, seed_origin)
        if not allowed:
            skipped.append({"url": record_url(url), "reason": why})
            continue
        word = _state_changing(url)
        if word:
            skipped.append({"url": record_url(url), "reason": STATE_CHANGING_PATH, "word": word})
            continue
        if sent >= max_requests:
            capped = True
            dropped += 1
            if len(not_fetched) < MAX_NOT_FETCHED_KEPT:
                not_fetched.append({"url": record_url(url), "reason": REQUEST_BUDGET,
                                    "depth": depth})
            continue
        if sent and interval:
            do_sleep(float(interval))

        try:
            status, found, text = do_fetch(url, headers, verb)
        except CrawlError as failed:
            stop = {"reason": failed.code, "url": record_url(url), "depth": depth,
                    "message": failed.message}
            break
        sent += 1
        found = found or {}
        content_type = str(found.get("content-type") or "")
        status = int(status)

        if status == 401:
            responses.append({"url": record_url(url), "status": status, "depth": depth,
                              "content_type": content_type, "session_applied": True})
            stop = {"reason": SESSION_EXPIRED, "url": record_url(url), "status": status,
                    "depth": depth}
            break
        if status == 429:
            responses.append({"url": record_url(url), "status": status, "depth": depth,
                              "content_type": content_type, "session_applied": True})
            stop = {"reason": RATE_LIMITED, "url": record_url(url), "status": status,
                    "retry_after": str(found.get("retry-after") or "") or None,
                    "depth": depth}
            break

        if 300 <= status < 400:
            location = str(found.get("location") or "")
            target = _normalise_url(location, url) if location else None
            reason = None
            if not target:
                reason = NOT_HTTP
            elif _challenge_path(target):
                reason = CHALLENGE_REQUIRED
            elif _sign_in_path(target):
                reason = REDIRECT_TO_SIGN_IN
            elif _origin_of(target) is None:
                reason = ORIGIN_UNREADABLE
            elif _origin_of(target)[1] != str(plan.get("host")):
                reason = OFF_HOST
            elif not _in_scope(assets, target, seed_origin)[0]:
                reason = OUT_OF_SCOPE
            elif _state_changing(target):
                reason = STATE_CHANGING_PATH
            elif depth + 1 > max_depth:
                reason = DEPTH_BUDGET
            redirects.append({
                "url": record_url(url), "status": status,
                "location": record_url(location), "target": record_url(target),
                "followed": reason is None, "reason": reason,
                "depth": depth, "session_applied": True,
            })
            if reason in (CHALLENGE_REQUIRED, REDIRECT_TO_SIGN_IN):
                stop = {"reason": reason, "url": record_url(url), "status": status,
                        "target": record_url(target), "depth": depth}
                break
            if reason is None and target:
                frontier.append((target, depth + 1))
            elif reason == OFF_HOST and _host_of(target or ""):
                discovered.add(str(_host_of(target or "")))
            continue

        if 200 <= status < 300:
            links = _links(text, url)
            forms = _form_actions(text, url)
            pages.append({
                "url": record_url(url),
                "status": status,
                "depth": depth,
                "content_type": content_type,
                "bytes": len((text or "").encode("utf-8")),
                "digest": hashlib.sha256((text or "").encode("utf-8")).hexdigest(),
                "title": _title(text),
                "links_found": len(links),
                "links_queued": min(len(links), MAX_LINKS_PER_PAGE),
                "forms": forms,
                "session_applied": True,
            })
            for link in links[:MAX_LINKS_PER_PAGE]:
                frontier.append((link, depth + 1))
            continue

        responses.append({"url": record_url(url), "status": status, "depth": depth,
                          "content_type": content_type, "session_applied": True})

    status_counts: Dict[str, int] = {}
    for row in pages + responses + redirects:
        key = str(row.get("status"))
        status_counts[key] = status_counts.get(key, 0) + 1
    caps_touched = []
    if capped:
        caps_touched.append("max_requests")
    if any(row.get("reason") == DEPTH_BUDGET for row in skipped):
        caps_touched.append("max_depth")

    record: Dict[str, Any] = {
        "reader": READER,
        "crawl_id": hashlib.sha256(("%s|%s" % (plan.get("plan_id"), at)).encode("utf-8")).hexdigest()[:32],
        "at": at,
        "method": verb,
        "plan": {
            "plan_id": plan.get("plan_id"),
            "program": plan.get("program"),
            "host": plan.get("host"),
            "seed": plan.get("seed"),
            "bounds": bounds,
            "asset": (plan.get("scope") or {}).get("asset"),
            "pace": plan.get("pace"),
            "policy": plan.get("policy"),
        },
        "session": plan.get("session"),
        "authenticated": True,
        "outcome": "stopped" if stop else "walked",
        "stop": stop,
        "requests_sent": sent,
        "pages": pages,
        "responses": responses,
        "redirects": redirects,
        "skipped": skipped,
        "discovered": {
            "hosts": sorted(discovered),
            "authorised": False,
            "note": ("A host seen in a link or a redirect is evidence about the target, not a "
                     "permission to walk it: it is recorded and never fetched, and it does not "
                     "widen the scope this crawl was given."),
        },
        "counts": {
            "pages": len(pages),
            "responses": len(responses),
            "redirects": len(redirects),
            "skipped": len(skipped),
            "off_host": sum(1 for row in skipped if row["reason"] == OFF_HOST),
            "out_of_scope": sum(1 for row in skipped if row["reason"] == OUT_OF_SCOPE),
            "state_changing": sum(1 for row in skipped if row["reason"] == STATE_CHANGING_PATH),
            "depth": sum(1 for row in skipped if row["reason"] == DEPTH_BUDGET),
            "already_seen": sum(1 for row in skipped if row["reason"] == ALREADY_SEEN),
        },
        "coverage": {
            "frontier_exhausted": bool(not stop and not capped and not frontier),
            "statuses": status_counts,
            "stop": (stop or {}).get("reason"),
            "capped": capped,
            "caps_touched": caps_touched,
            "frontier_remaining": len(frontier),
            "not_fetched": not_fetched,
            "not_fetched_total": dropped,
            "note": ("frontier_exhausted says the discovered frontier ran out with no stop "
                     "and no cap. It is not a claim that the area behind the login was "
                     "covered: a walk whose pages all answered 403 ends with it true, and its "
                     "statuses say 403."),
        },
        "retention": {"days": RETENTION_DAYS, "declared_at": at, "note": RETENTION_NOTE},
        "material": {
            "applied_to_requests": sent,
            "kept": False,
            "note": ("The session's cookies and headers were sent with every request and kept "
                     "nowhere: this record carries the session's label and its proof, a digest "
                     "of each page and never the page."),
        },
    }
    return _material_free(record, session)


def _material_free(record: Dict[str, Any], session: Mapping[str, Any]) -> Dict[str, Any]:
    """Scrub the record, then prove the scrub: a leaking record is refused, not returned."""
    secrets = sessions.secrets_of(dict(session))
    keep = sessions.keep_fields(dict(session))
    cleaned = sessions.scrub_document(record, secrets, keep)
    text = json.dumps(cleaned, sort_keys=True, ensure_ascii=False)
    for secret in secrets:
        if secret and secret in text:
            raise CrawlError(
                "material_in_record",
                "The record still carried a value from the session after redaction, so it is "
                "not returned: a crawl that leaks the login it carried has cost more than it "
                "found.",
            )
    return cleaned


def refusals_table() -> List[Dict[str, str]]:
    """Every reason this module can give, with what kind it is. Read by scripts/crawl.py."""
    return [{"reason": reason, "kind": KINDS[reason]} for reason in sorted(KINDS)]
