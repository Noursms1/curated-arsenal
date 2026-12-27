# -*- coding: utf-8 -*-
"""Callers, plans and access requests: who may run a tool, and for how long.

Two places hold this, on purpose.

  * ``config/api_keys.json`` is the baseline. It is committed, it is what
    ``scripts/add_key.py`` writes, and it is read-only on the deployment: a
    change there is a commit.
  * a small state document in an external store holds what changes at runtime:
    callers created by an approval, the plan each caller is on, suspensions,
    and the access requests waiting for a decision. A serverless function keeps
    nothing between invocations and its filesystem is read-only, so this cannot
    live inside the deployment.

Runtime records win over the baseline for plan and status, with one exception:
a caller revoked in the committed file stays revoked. An explicit commit is the
owner's own instruction, and no runtime action undoes it.

Fail closed. A state document that cannot be read denies every caller, because
the baseline cannot express a suspension and answering from it would let a
suspended caller through. A state document that has never been written is not
that failure: it seeds from the baseline, so a fresh deploy keeps working, and
the first admin action writes it.

A request is not an approval. ``submit_request`` appends a pending record and
nothing else: no key, no caller, no scan. ``approve`` is the only thing that
creates a caller, and the plaintext key exists once, in its return value.

Every caller carries three explicit numbers (``engine.limits``): a per-minute
rate, a daily quota and a concurrency ceiling. They come from the plan, unless the
key declares its own or holds an active exception. A change to any of them is
written to the same document as the change itself, in an append-only list of
events, so a number that moved can be read back with what it was before, what it
became and why. Two keys that name the same ``account`` are one caller for every
ceiling in this file: issuing another key is not a way around a limit.

Deletion is the way back out. ``delete_request`` and ``delete_caller`` remove
the record itself - the name, the address, the use case, the hash - and leave a
record that a deletion happened: when, who did it, and what kind of object it
was. A caller's key is revoked in the same save that removes the caller, so
there is no moment, and no failure path, in which the record is gone and its
key still resolves. The deletion list is what the admin view reads; the event
list is the audit log, and a deletion writes to both in one save, from one
reading of the clock, so the two cannot name different times or different
actors.

The document carries a version, and this build reads the versions it knows and
refuses the rest. A version it does not know is not read in part: reading the
fields it recognises and saving the document back is how a field nobody
understood gets deleted.
"""
from __future__ import annotations

import datetime
import hmac
import json
import os
import re
import contextlib
import secrets
import threading

try:  # POSIX only; the deployment and the test suite are both Linux.
    import fcntl
except ImportError:  # pragma: no cover - a Windows developer machine still runs
    fcntl = None
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import audit
from . import contract, environment, limits
from .keys import hash_key
from .plans import PlanCatalogue
from .refusal import APP_GUARD, PARTY_LABELS, require_party

STATUS_PENDING = "pending"
STATUS_ACTIVE = "active"
STATUS_SUSPENDED = "suspended"
CALLER_STATUSES = (STATUS_PENDING, STATUS_ACTIVE, STATUS_SUSPENDED)

REQUEST_PENDING = "pending"

#: An invitation's own states. `expired` is not stored: it is read from the clock, so a
#: link that outlives its window cannot look live just because nobody wrote to it.
INVITE_PENDING = "pending"
INVITE_SENT = "sent"
INVITE_FAILED = "failed"
INVITE_REDEEMED = "redeemed"
INVITE_REVOKED = "revoked"
INVITE_EXPIRED = "expired"
INVITE_STATUSES = (INVITE_PENDING, INVITE_SENT, INVITE_FAILED, INVITE_REDEEMED,
                   INVITE_REVOKED, INVITE_EXPIRED)
REQUEST_APPROVED = "approved"
REQUEST_REJECTED = "rejected"
REQUEST_STATUSES = (REQUEST_PENDING, REQUEST_APPROVED, REQUEST_REJECTED)

# The document's version. Every shape this build has written is in STATE_SCHEMAS
# below; a document that carries a version this build does not know is refused
# rather than read in part, and every save writes the current version.
STATE_VERSION = 7
MAX_EVENTS = 500
MAX_INVITATIONS = 200

#: The send caps, in the document rather than in a process, so they survive a restart and
#: are counted the same way by every instance. Both windows are rolling: a fixed window
#: lets a caller send the whole allowance either side of midnight.
MAX_INVITATION_SENDS_PER_DAY = 20
MAX_INVITATION_SENDS_PER_ADDRESS = 2
INVITATION_DAY_SECONDS = 24 * 60 * 60
INVITATION_ADDRESS_WINDOW_SECONDS = 7 * 24 * 60 * 60
#: How much of the send log is kept. Long enough for the seven-day window, and bounded so
#: a document does not grow without a ceiling.
MAX_INVITATION_SENDS_KEPT = 2000

INVITATION_SENDS = "invitation_sends"
SUPPRESSIONS = "suppressions"

# The actions the event list records. A closed set: an event a reader cannot look
# up is a line in an audit trail that answers no question.
EVENT_PLAN_CHANGED = "plan_changed"
EVENT_LIMITS_DECLARED = "limits_declared"
EVENT_LIMITS_CLEARED = "limits_cleared"
EVENT_EXCEPTION_GRANTED = "exception_granted"
EVENT_APPROVED = "caller_approved"
EVENT_SUSPENDED = "caller_suspended"
EVENT_REACTIVATED = "caller_reactivated"
EVENT_KEY_REISSUED = "key_reissued"
EVENT_DELETED = "deleted"
EVENT_ACTIONS = (EVENT_PLAN_CHANGED, EVENT_LIMITS_DECLARED, EVENT_LIMITS_CLEARED,
                 EVENT_EXCEPTION_GRANTED, EVENT_APPROVED, EVENT_SUSPENDED,
                 EVENT_REACTIVATED, EVENT_KEY_REISSUED, EVENT_DELETED)

# The plans whose committed declaration was a null ceiling. The migration gives every
# key that was on one of them an explicit number, because "null meant the deployment's
# own limit" is exactly the undefined meaning this build removed.
LEGACY_NULL_PLANS = ("free",)

# Who a deletion record names as the actor. The admin surface has one identity,
# the holder of the admin secret, and nothing narrower to record: there is no
# account behind it, and the address hash is not kept in a deletion record.
DELETION_ACTOR = "admin"
DELETION_KINDS = ("request", "caller")

# Every shape this build has written, and the fields each one may carry. Two is
# production before this change, and also the shape the delete branch wrote - it
# added ``deletions`` without moving the version, which is why the field is
# allowed on 2. Three is the limits branch, which added ``events``. Four is both.
STATE_SCHEMAS = {
    2: ("callers", "requests", "revoked_digests", "deletions"),
    3: ("callers", "requests", "revoked_digests", "events"),
    4: ("callers", "requests", "revoked_digests", "deletions", "events"),
    5: ("callers", "requests", "revoked_digests", "deletions", "events"),
    6: ("callers", "requests", "revoked_digests", "deletions", "events", "invitations"),
    7: ("callers", "requests", "revoked_digests", "deletions", "events", "invitations",
        "invitation_sends", "suppressions"),
}

# Version 7 adds ``invitation_sends`` and ``suppressions``: the log the send caps are
# counted from, and the list an unsubscribe writes. Both belong in the same document as
# the invitation they are checked against, because a cap decided from a separate read is
# a cap two requests can both pass.
#
# Version 6 adds ``invitations``: an invitation is its own object, not a request, because
# it exists before anyone has asked for anything and outlives the request it becomes.
#
# Version 5 adds no list: it adds the ``settings`` map, and with it a ``notification``
# on each request. The version moved because a v4 build reading a v5 document would
# drop both on its next save - which is the one thing this versioning exists to stop.
FIRST_VERSION_WITH_SETTINGS = 5
STATE_PATH_ENV = "ARSENAL_STATE_PATH"
STATE_URL_ENV = "ARSENAL_STATE_URL"
STATE_TOKEN_ENV = "ARSENAL_STATE_TOKEN"
STATE_PREFIX_ENV = "ARSENAL_STATE_PREFIX"
DEFAULT_STATE_PATH = os.path.join("data", "access", "state.json")
# The key file a preview reads: no keys, so no production key resolves on it.
PREVIEW_BASELINE_PATH = os.path.join("config", "api_keys.preview.json")
DEFAULT_STATE_PREFIX = "arsenal:access:v1"
STORE_TIMEOUT_SECONDS = 5

# Same floor as engine.keys: a shorter key is never a key.
MIN_KEY_LENGTH = 24
TOUCH_SECONDS = 60
MAX_REQUESTS = 500
MAX_DELETIONS = 200
MAX_PENDING_PER_ADDRESS = 5

#: How many times a write that lost a race is re-applied before it is refused. Three is
#: enough for a burst of simultaneous writers to settle and short enough that a client
#: waits for one answer rather than for a queue to drain.
MAX_WRITE_ATTEMPTS = 3

#: Where the revision that a write compares against lives. Beside the document and not
#: inside it, so the document's own version and schema stay exactly as they were and a
#: build that knows nothing about revisions still reads it.
REVISION_SUFFIX = ":revision"

#: The compare-and-swap, run inside Redis as one atomic step. WATCH cannot be used over
#: the REST API (Upstash does not support it there), and a script can.
#:
#: KEYS[1] the document, KEYS[2] its revision. ARGV[1] the revision the writer read,
#: ARGV[2] the document to write. Returns 1 when it wrote and 0 when somebody else did.
CAS_SCRIPT = """
local current = redis.call('GET', KEYS[2])
if (current or '0') ~= ARGV[1] then
  return 0
end
redis.call('SET', KEYS[1], ARGV[2])
redis.call('INCR', KEYS[2])
return 1
"""

#: The marker a state carries between the read and the write: which revision it came from.
REVISION_MARKER = "__revision__"
MAX_NAME = 120
MAX_EMAIL = 254
MIN_USE_CASE = 10
MAX_USE_CASE = 1000

EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$")
LABEL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,47}$")
_SPACES = re.compile(r"\s+")

# Environment names a Redis-for-Vercel integration injects, in the order this
# module prefers them. The first pair that is present wins.
URL_ENV_NAMES = (STATE_URL_ENV, "UPSTASH_REDIS_REST_URL", "KV_REST_API_URL")
TOKEN_ENV_NAMES = (STATE_TOKEN_ENV, "UPSTASH_REDIS_REST_TOKEN", "KV_REST_API_TOKEN")


class AccessError(Exception):
    """A refusal that carries the API response it should produce."""

    def __init__(
        self,
        message: str,
        code: str = "invalid_request",
        http_status: int = 400,
        reason: Optional[str] = None,
        party: Optional[str] = None,
        detail: Optional[Dict[str, Any]] = None,
    ):
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status
        self.reason = reason
        # What the refusal carries beyond its sentence: a wait, a count, the thing that
        # was refused. The route merges it into the envelope's detail.
        self.detail = dict(detail or {})
        # The same rule the route-level denials follow: a code that carries a
        # party's decision cannot be raised without one, and a refusal whose
        # raiser knows the party can name it even when the code does not imply it.
        self.party = require_party(code, party)
        self.party_label = PARTY_LABELS[self.party] if self.party else None


class StateUnavailable(Exception):
    """The state document could not be read or written."""


class _StaleState(Exception):
    """Internal: the document moved between this write's read and its save.

    Never leaves this module: ``atomic_write`` re-applies the change against the fresh
    document, and turns a third failure into a refusal a caller can read.
    """


def atomic_write(view: Any) -> Any:
    """Run a write so that a concurrent one cannot be silently erased.

    The change is applied to a document read under a revision, saved only if that
    revision is still current, and re-applied from the top against the fresh document
    when it is not. Re-applying rather than retrying the save is the whole point: a
    retry that saved the stale copy would write over the newer one, which is the bug
    this exists to stop.
    """
    from functools import wraps

    @wraps(view)
    def wrapper(self, *args: Any, **kwargs: Any) -> Any:
        for attempt in range(MAX_WRITE_ATTEMPTS):
            try:
                return view(self, *args, **kwargs)
            except _StaleState:
                if attempt + 1 >= MAX_WRITE_ATTEMPTS:
                    break
        raise AccessError(
            "The access state changed while this was being written, so nothing was saved. "
            "The other change is intact; try this one again.",
            code="state_conflict",
            http_status=409,
            reason="state_conflict",
        )

    return wrapper


# ---------------------------------------------------------------- records
@dataclass
class Caller:
    id: str
    label: str
    sha256: str
    plan: str
    status: str
    created_at: str
    last_used_at: Optional[str] = None
    note: Optional[str] = None
    origin: str = "state"
    account: Optional[str] = None
    expires_at: Optional[str] = None
    declared: Optional[Dict[str, Any]] = None
    exception: Optional[Dict[str, Any]] = None

    @property
    def account_id(self) -> str:
        """The identity every ceiling in this build counts against.

        Two keys that name the same account are one caller for the rate, the quota
        and the concurrency ceiling. A key with no account of its own is its own.
        """
        return self.account or self.id

    def public(self) -> Dict[str, Any]:
        """What an admin view may see: everything but the hash."""
        return {
            "id": self.id,
            "label": self.label,
            "account": self.account_id,
            "plan": self.plan,
            "status": self.status,
            "created_at": self.created_at,
            "last_used_at": self.last_used_at,
            "note": self.note,
            "origin": self.origin,
            "expires_at": self.expires_at,
            "declared": self.declared,
            "exception": self.exception,
        }


def new_id(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(9)


def _now() -> str:
    return contract.isoformat(contract.utc_now())


def _clean(value: Any, limit: int) -> str:
    text = _SPACES.sub(" ", str(value or "")).strip()
    return text[:limit]


def normalise_request_fields(name: Any, email: Any, use_case: Any) -> Dict[str, str]:
    """Validate what the public form sent. Raises AccessError with a reason."""
    clean_name = _clean(name, MAX_NAME + 1)
    if not clean_name:
        raise AccessError("name is required.", reason="name_required")
    if len(clean_name) > MAX_NAME:
        raise AccessError("name is too long (max %d characters)." % MAX_NAME, reason="name_too_long")

    clean_email = str(email or "").strip().lower()
    if not clean_email:
        raise AccessError("email is required.", reason="email_required")
    if len(clean_email) > MAX_EMAIL or not EMAIL_RE.match(clean_email):
        raise AccessError("email does not look like an email address.", reason="invalid_email")

    clean_use = str(use_case or "").strip()
    if len(clean_use) < MIN_USE_CASE:
        raise AccessError(
            "Tell us in a sentence what you will use it for (at least %d characters)."
            % MIN_USE_CASE,
            reason="use_case_too_short",
        )
    if len(clean_use) > MAX_USE_CASE:
        raise AccessError(
            "That is longer than %d characters; a short paragraph is enough." % MAX_USE_CASE,
            reason="use_case_too_long",
        )
    return {"name": clean_name, "email": clean_email, "use_case": clean_use}


def normalise_address(value: Any) -> str:
    """An address as the caps and the suppression list compare it: lowercased, trimmed."""
    return str(value or "").strip().lower()


def _seconds_until(iso_moment: str) -> float:
    """Seconds from now until an ISO moment written the way this file writes them."""
    try:
        deadline = time.mktime(time.strptime(iso_moment, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
    except (TypeError, ValueError):
        return float("inf")
    return deadline - time.time()


def default_label(email: str) -> str:
    """A label from the address, before the admin has a say."""
    local = (email or "").split("@", 1)[0].lower()
    candidate = re.sub(r"[^a-z0-9._-]+", "-", local).strip("-._")
    candidate = re.sub(r"-{2,}", "-", candidate)[:40]
    if not candidate or not LABEL_RE.match(candidate):
        candidate = "caller-" + secrets.token_hex(3)
    return candidate


# ---------------------------------------------------------------- stores
class FileStateStore:
    """A JSON document on disk: for local runs and tests.

    The deployment filesystem is read-only, so a write here fails with a clear
    error rather than pretending to have saved something.
    """

    kind = "file"

    def __init__(self, path: str, last_used_path: Optional[str] = None):
        self.path = os.path.abspath(path)
        self.last_used_path = last_used_path or (self.path + ".last-used.json")
        self.revision_path = self.path + ".revision"
        self.lock_path = self.path + ".lock"
        self._lock = threading.Lock()

    def load_doc(self) -> Optional[Dict[str, Any]]:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as exc:
            raise StateUnavailable("the access state file could not be read: %s" % exc)
        if not isinstance(payload, dict):
            raise StateUnavailable("the access state file is not a JSON object")
        return payload

    def save_doc(self, doc: Dict[str, Any]) -> None:
        directory = os.path.dirname(self.path)
        temporary = self.path + ".tmp"
        try:
            os.makedirs(directory, exist_ok=True)
            with open(temporary, "w", encoding="utf-8") as handle:
                json.dump(doc, handle, indent=2, ensure_ascii=False, sort_keys=False)
                handle.write("\n")
            os.replace(temporary, self.path)
        except OSError as exc:
            raise StateUnavailable(
                "the access state could not be written to %s: %s. The deployment "
                "filesystem is read-only; configure an external store." % (self.path, exc)
            )

    @contextlib.contextmanager
    def _exclusive(self):
        """One writer at a time, across processes where the platform allows it."""
        os.makedirs(os.path.dirname(self.lock_path), exist_ok=True)
        with open(self.lock_path, "a+", encoding="utf-8") as handle:
            if fcntl is not None:
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                if fcntl is not None:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def _read_revision(self) -> int:
        try:
            with open(self.revision_path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, ValueError):
            return 0
        try:
            return int((payload or {}).get("revision") or 0)
        except (AttributeError, TypeError, ValueError):
            return 0

    def load_with_revision(self) -> Tuple[Optional[Dict[str, Any]], int]:
        """The document and the revision it was read at, which a write compares against.

        The revision is read first, and the order is the whole point. A writer moves the
        revision before it writes the document, so a reader that took the document first
        and the revision second can pair the document it read with a revision another
        writer has already moved to - and a write comparing against that revision is
        accepted and writes over the change it never saw. Revision first can only pair a
        document with a revision at or behind it, and a write at a revision that has
        since moved is refused.
        """
        revision = self._read_revision()
        return self.load_doc(), revision

    def compare_and_set(self, doc: Dict[str, Any], expected: int) -> bool:
        """Write the document only if its revision is still the one the writer read."""
        with self._exclusive():
            if self._read_revision() != int(expected or 0):
                return False
            # The document is written first and the revision second, and the order is
            # the whole point. A reader takes the revision before the document, so a
            # reader that lands between these two writes sees the new document with
            # the old revision and loses its swap - a retry. The other order, revision
            # first, lets a reader land between them and see a new revision with the
            # old document: its swap is then accepted against a document it never saw,
            # and the write that had already landed is lost with no error on either
            # call. A crash between these two leaves the document ahead of the
            # revision, which the next writer re-reads and merges rather than
            # overwrites.
            self.save_doc(doc)
            with open(self.revision_path + ".tmp", "w", encoding="utf-8") as handle:
                json.dump({"revision": int(expected or 0) + 1}, handle)
                handle.write("\n")
            os.replace(self.revision_path + ".tmp", self.revision_path)
            return True

    def last_used_map(self) -> Dict[str, str]:
        try:
            with open(self.last_used_path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
        except (OSError, ValueError):
            return {}
        return payload if isinstance(payload, dict) else {}

    def set_last_used(self, caller_id: str, moment: str) -> None:
        with self._lock:
            current = self.last_used_map()
            current[caller_id] = moment
            try:
                os.makedirs(os.path.dirname(self.last_used_path), exist_ok=True)
                temporary = self.last_used_path + ".tmp"
                with open(temporary, "w", encoding="utf-8") as handle:
                    json.dump(current, handle, indent=2, ensure_ascii=False)
                    handle.write("\n")
                os.replace(temporary, self.last_used_path)
            except OSError as exc:
                raise StateUnavailable("last-used could not be written: %s" % exc)


class RedisRestStateStore:
    """A Redis database over its REST API, for a serverless deployment.

    One document holds callers and requests. Last-used times are separate hash
    fields, so the frequent write does not rewrite the document. Only
    ``requests`` is used: it is already a dependency, and the REST protocol
    needs no client library.
    """

    kind = "redis"

    def __init__(self, url: str, token: str, prefix: str = DEFAULT_STATE_PREFIX,
                 timeout: int = STORE_TIMEOUT_SECONDS):
        self.url = url.rstrip("/")
        self.token = token
        self.prefix = prefix.rstrip(":") or DEFAULT_STATE_PREFIX
        self.timeout = timeout
        self._doc_key = self.prefix + ":state"
        self._last_key = self.prefix + ":last-used"
        self._revision_key = self._doc_key + REVISION_SUFFIX

    def _command(self, *parts: Any) -> Any:
        import requests  # imported here so a deployment without it still boots

        try:
            response = requests.post(
                self.url,
                json=[str(part) for part in parts],
                headers={
                    "Authorization": "Bearer " + self.token,
                    "Content-Type": "application/json",
                },
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise StateUnavailable("the state store is unreachable (%s)" % exc.__class__.__name__)
        if response.status_code >= 400:
            raise StateUnavailable("the state store answered %d" % response.status_code)
        try:
            payload = response.json()
        except ValueError:
            raise StateUnavailable("the state store did not answer JSON")
        if isinstance(payload, dict) and payload.get("error"):
            raise StateUnavailable("the state store refused the command: %s" % payload["error"])
        return payload.get("result") if isinstance(payload, dict) else None

    def load_doc(self) -> Optional[Dict[str, Any]]:
        raw = self._command("GET", self._doc_key)
        if raw is None:
            return None
        if not isinstance(raw, str):
            raise StateUnavailable("the state store returned an unexpected value")
        try:
            payload = json.loads(raw)
        except ValueError:
            raise StateUnavailable("the stored access state is not JSON")
        if not isinstance(payload, dict):
            raise StateUnavailable("the stored access state is not a JSON object")
        return payload

    def save_doc(self, doc: Dict[str, Any]) -> None:
        self._command("SET", self._doc_key, json.dumps(doc, ensure_ascii=False))

    def load_with_revision(self) -> Tuple[Optional[Dict[str, Any]], int]:
        """The document and its revision, read in one round trip so they cannot skew."""
        raw = self._command("MGET", self._doc_key, self._revision_key)
        if not isinstance(raw, list) or len(raw) < 2:
            raise StateUnavailable("the state store returned an unexpected value")
        document: Optional[Dict[str, Any]] = None
        if raw[0]:
            try:
                document = json.loads(raw[0])
            except (TypeError, ValueError):
                raise StateUnavailable("the stored access state is not JSON")
            if not isinstance(document, dict):
                raise StateUnavailable("the stored access state is not a JSON object")
        try:
            revision = int(raw[1] or 0)
        except (TypeError, ValueError):
            revision = 0
        return document, revision

    def compare_and_set(self, doc: Dict[str, Any], expected: int) -> bool:
        """One atomic step in Redis: compare the revision, write, advance it."""
        payload = json.dumps(doc, ensure_ascii=False)
        answer = self._command("EVAL", CAS_SCRIPT, "2", self._doc_key, self._revision_key,
                               str(int(expected or 0)), payload)
        return str(answer) == "1"

    def last_used_map(self) -> Dict[str, str]:
        raw = self._command("HGETALL", self._last_key)
        if not raw:
            return {}
        if isinstance(raw, dict):
            return {str(key): str(value) for key, value in raw.items()}
        if isinstance(raw, list):
            # Redis answers a flat [field, value, ...] list.
            return {str(raw[index]): str(raw[index + 1]) for index in range(0, len(raw) - 1, 2)}
        return {}

    def set_last_used(self, caller_id: str, moment: str) -> None:
        self._command("HSET", self._last_key, caller_id, moment)


def state_store_from_env(base_dir: Optional[str] = None, env: Optional[Dict[str, str]] = None):
    """The store this deployment is configured with, scoped to the environment it is in.

    A Redis REST pair wins; otherwise a JSON file beside the app, which works
    locally and is read-only on a serverless deployment.

    A deployment that is not production gets its own document name, derived from the
    configured one and never equal to it (``engine/environment.py``). A Vercel preview
    inherits production's environment variables, so without this a preview of the admin
    page would list production's callers and every action on it would change production.
    Deployment Protection is a second layer over that separation, not a substitute for it.
    Every other store in this codebase - usage, history, the pilot book, quotas, sessions -
    derives from this function, so this is the one place the separation has to hold.
    """
    source = os.environ if env is None else env
    base = os.path.abspath(base_dir or os.getcwd())
    url = _first_present(source, URL_ENV_NAMES)
    token = _first_present(source, TOKEN_ENV_NAMES)
    if url and token:
        prefix = environment.scope_prefix(
            source.get(STATE_PREFIX_ENV) or DEFAULT_STATE_PREFIX, source)
        return RedisRestStateStore(url, token, prefix)
    configured = source.get(STATE_PATH_ENV) or DEFAULT_STATE_PATH
    path = configured if os.path.isabs(configured) else os.path.join(base, configured)
    return FileStateStore(environment.scope_path(path, source))


def _first_present(source: Dict[str, str], names) -> Optional[str]:
    for name in names:
        value = (source.get(name) or "").strip()
        if value:
            return value
    return None


# ---------------------------------------------------------------- the state
class StateUnreadable(Exception):
    """A document this build will not read: an unknown version, or a field of the wrong shape."""


def state_version(payload: Dict[str, Any]) -> int:
    """The version this document declares, or a refusal.

    No version, a version that is not a whole number, and a version this build does
    not know are all refusals. The alternative - reading the fields that look
    familiar - is how a document from a newer build loses what that build wrote,
    because the next save writes only what the older code understood.
    """
    raw = payload.get("version")
    if raw is None:
        raise StateUnreadable(
            "the document carries no version, so this build cannot tell which shape "
            "it is")
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise StateUnreadable("the document's version is %r, not a whole number" % (raw,))
    if raw not in STATE_SCHEMAS:
        raise StateUnreadable(
            "version %d is not one this build reads; it reads %s. A document from a "
            "newer build is refused rather than read in part, because saving it back "
            "would drop the fields this build does not know."
            % (raw, ", ".join(str(item) for item in sorted(STATE_SCHEMAS))))
    return raw


def _map_field(payload: Dict[str, Any], name: str, version: int) -> Dict[str, Any]:
    """One map from the document, if this version is allowed to carry it.

    Same rule as ``_field``: a version that cannot carry the field and a document
    that has it is a refusal, not a field to ignore. Only scalars survive, because a
    setting is a value a reader can act on, not a structure to interpret.
    """
    if version < FIRST_VERSION_WITH_SETTINGS:
        if name in payload:
            raise StateUnreadable(
                "version %d cannot carry %s, and this document has it" % (version, name))
        return {}
    value = payload.get(name)
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise StateUnreadable(
            "%s must be a map, and this document has %s" % (name, type(value).__name__))
    return {str(key): item for key, item in value.items()
            if isinstance(item, (str, int, float, bool))}


def _field(payload: Dict[str, Any], name: str, version: int) -> List[Any]:
    """One list from the document, if this version is allowed to carry it.

    A field the version does not allow is a refusal, not a field to ignore: a
    version 2 document carrying events means the version is wrong, and guessing
    which of the two is right is how a schema drifts without anyone deciding it.
    """
    if name not in STATE_SCHEMAS[version]:
        if name in payload:
            raise StateUnreadable(
                "version %d cannot carry %s, and this document has it" % (version, name))
        return []
    value = payload.get(name)
    if value is None:
        return []
    if not isinstance(value, list):
        raise StateUnreadable(
            "%s must be a list, not %s" % (name, type(value).__name__))
    return value


def _normalise_state(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Convert one stored document to this build's shape, or refuse it."""
    version = state_version(payload)
    callers: List[Dict[str, Any]] = []
    seen = set()
    for entry in _field(payload, "callers", version):
        if not isinstance(entry, dict):
            continue
        caller_id = str(entry.get("id") or "").strip()
        label = str(entry.get("label") or "").strip()
        digest = str(entry.get("sha256") or "").strip().lower()
        if not caller_id or not label or caller_id in seen:
            continue
        seen.add(caller_id)
        status = str(entry.get("status") or STATUS_ACTIVE).strip().lower()
        callers.append(
            {
                "id": caller_id,
                "label": label,
                "sha256": digest,
                "plan": str(entry.get("plan") or "").strip().lower() or None,
                "status": status if status in CALLER_STATUSES else STATUS_SUSPENDED,
                "created_at": entry.get("created_at"),
                "note": entry.get("note"),
                "origin": entry.get("origin") or "state",
                "account": str(entry.get("account") or "").strip() or None,
                "expires_at": entry.get("expires_at"),
                "declared": entry.get("declared") if isinstance(entry.get("declared"), dict) else None,
                "limits": entry.get("limits") if isinstance(entry.get("limits"), dict) else None,
                # A legacy record carried the ceiling at the top level. It is kept so
                # the migration can see the null it was written with and say so.
                "rate_limit_per_minute": entry.get("rate_limit_per_minute"),
            }
        )
    requests: List[Dict[str, Any]] = []
    for entry in _field(payload, "requests", version):
        if not isinstance(entry, dict):
            continue
        request_id = str(entry.get("id") or "").strip()
        if not request_id:
            continue
        status = str(entry.get("status") or REQUEST_PENDING).strip().lower()
        requests.append(
            {
                "id": request_id,
                "name": entry.get("name"),
                "email": entry.get("email"),
                "use_case": entry.get("use_case"),
                "status": status if status in REQUEST_STATUSES else REQUEST_PENDING,
                "created_at": entry.get("created_at"),
                "decided_at": entry.get("decided_at"),
                "decided_note": entry.get("decided_note"),
                "caller_id": entry.get("caller_id"),
                "address_hash": entry.get("address_hash"),
                # The announcement's state, when this request has been through one.
                # Absent on a document written before version 5, which means no
                # announcement was attempted rather than one that failed.
                "notification": (entry.get("notification")
                                 if isinstance(entry.get("notification"), dict) else None),
            }
        )
    revoked = [str(item).strip().lower() for item in _field(payload, "revoked_digests", version)
               if isinstance(item, str) and str(item).strip()]
    events: List[Dict[str, Any]] = []
    for entry in _field(payload, "events", version):
        if not isinstance(entry, dict):
            continue
        action = str(entry.get("action") or "").strip()
        if action not in EVENT_ACTIONS:
            continue
        events.append(
            {
                "id": entry.get("id"),
                "at": entry.get("at"),
                "action": action,
                "caller": entry.get("caller"),
                "caller_id": entry.get("caller_id"),
                "before": entry.get("before"),
                "after": entry.get("after"),
                "reason": entry.get("reason"),
                "actor": entry.get("actor") or "system",
            }
        )
    invitations: List[Dict[str, Any]] = []
    for entry in _field(payload, "invitations", version):
        if not isinstance(entry, dict):
            continue
        invitation_id = str(entry.get("id") or "").strip()
        digest = str(entry.get("digest") or "").strip()
        address = str(entry.get("email") or "").strip()
        if not invitation_id or not digest or not address:
            continue
        status = str(entry.get("status") or INVITE_PENDING).strip().lower()
        invitations.append({
            "id": invitation_id,
            "email": address,
            "name": entry.get("name"),
            "digest": digest,
            "status": status if status in INVITE_STATUSES else INVITE_PENDING,
            "created_at": entry.get("created_at"),
            "expires_at": entry.get("expires_at"),
            "issued_by": entry.get("issued_by") or "admin",
            "invited_by": entry.get("invited_by") or entry.get("issued_by") or "admin",
            "invited_at": entry.get("invited_at") or entry.get("created_at"),
            "reason": entry.get("reason"),
            "sent_at": entry.get("sent_at"),
            "redeemed_at": entry.get("redeemed_at"),
            "caller_id": entry.get("caller_id"),
            "revoked_at": entry.get("revoked_at"),
            "attempts": entry.get("attempts"),
            "last_error": entry.get("last_error"),
            "note": entry.get("note"),
        })
    sends: List[Dict[str, Any]] = []
    for entry in _field(payload, "invitation_sends", version):
        if not isinstance(entry, dict):
            continue
        address = normalise_address(entry.get("email"))
        if not address:
            continue
        try:
            epoch = float(entry.get("epoch") or 0)
        except (TypeError, ValueError):
            epoch = 0.0
        sends.append({"email": address, "invitation": entry.get("invitation"),
                      "kind": str(entry.get("kind") or "mint"), "at": entry.get("at"),
                      "epoch": epoch, "by": entry.get("by") or "admin"})
    suppressions: List[Dict[str, Any]] = []
    for entry in _field(payload, "suppressions", version):
        if not isinstance(entry, dict):
            continue
        address = normalise_address(entry.get("email"))
        if not address:
            continue
        suppressions.append({"email": address, "at": entry.get("at"),
                             "source": str(entry.get("source") or "unsubscribe")})
    deletions: List[Dict[str, Any]] = []
    for entry in _field(payload, "deletions", version):
        if not isinstance(entry, dict):
            continue
        at = str(entry.get("at") or "").strip()
        if not at:
            continue
        kind = str(entry.get("object") or "").strip().lower()
        deletions.append(
            {
                "id": str(entry.get("id") or "").strip() or new_id("del_"),
                "at": at,
                "actor": str(entry.get("actor") or "").strip() or DELETION_ACTOR,
                "object": kind if kind in DELETION_KINDS else "unknown",
            }
        )
    # The conversion: whatever version this document was written in, it leaves here
    # as the current one, carrying every field its own version allowed. A list the
    # version did not have is empty, which is what that version meant by it; nothing
    # is invented to fill it, so a deletion that predates the event list stays a
    # deletion with no event rather than one with a made-up actor and time.
    return {"version": STATE_VERSION, "callers": callers, "requests": requests,
            "revoked_digests": revoked, "deletions": deletions,
            "events": events[-MAX_EVENTS:], "settings": _map_field(payload, "settings", version),
            "invitations": invitations[-MAX_INVITATIONS:],
            "invitation_sends": sends[-MAX_INVITATION_SENDS_KEPT:],
            "suppressions": suppressions}


class AccessControl:
    """Who may call the API, what plan they are on, and who is asking to join."""

    def __init__(
        self,
        plans: Optional[PlanCatalogue] = None,
        store_factory: Optional[Callable[[], Any]] = None,
        key_store_factory: Optional[Callable[[], Any]] = None,
        base_dir: Optional[str] = None,
        baseline_path: Optional[str] = None,
    ):
        self.base_dir = os.path.abspath(base_dir or os.getcwd())
        self.plans = plans or PlanCatalogue(base_dir=self.base_dir)
        self._store_factory = store_factory or (lambda: state_store_from_env(self.base_dir))
        self._key_store_factory = key_store_factory
        if baseline_path is None and environment.is_preview():
            # A preview must not accept a production key, and its caller list must not be
            # production's: the committed key file is replaced by an empty one.
            baseline_path = PREVIEW_BASELINE_PATH
        configured = baseline_path or os.path.join("config", "api_keys.json")
        self.baseline_path = (
            configured if os.path.isabs(configured) else os.path.join(self.base_dir, configured)
        )
        self._lock = threading.Lock()
        self._baseline_cache: Dict[str, Tuple[Optional[float], List[Dict[str, Any]]]] = {}
        self._touched: Dict[str, float] = {}

    # ------------------------------------------------------------ plumbing
    @property
    def store(self):
        return self._store_factory()

    def _key_store(self):
        if self._key_store_factory is None:
            return None
        try:
            return self._key_store_factory()
        except Exception:  # noqa: BLE001 - a missing key store is handled upstream
            return None

    def baseline_entries(self) -> List[Dict[str, Any]]:
        """Every entry in the committed key file, revoked ones included."""
        store = self._key_store()
        path = getattr(store, "path", None) or self.baseline_path
        return self._baseline(path)

    def _baseline(self, path: str) -> List[Dict[str, Any]]:
        with self._lock:
            try:
                mtime = os.path.getmtime(path)
            except OSError:
                self._baseline_cache[path] = (None, [])
                return []
            cached = self._baseline_cache.get(path)
            if cached and cached[0] == mtime:
                return cached[1]
            entries: List[Dict[str, Any]] = []
            try:
                with open(path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
            except (OSError, ValueError):
                self._baseline_cache[path] = (mtime, [])
                return []
            raw = payload.get("keys") if isinstance(payload, dict) else None
            for entry in raw if isinstance(raw, list) else []:
                if not isinstance(entry, dict):
                    continue
                label = str(entry.get("label") or "").strip()
                digest = str(entry.get("sha256") or "").strip().lower()
                if not label or len(digest) != 64:
                    continue
                entries.append(
                    {
                        "label": label,
                        "sha256": digest,
                        "created_at": entry.get("created_at"),
                        "revoked": bool(entry.get("revoked", False)),
                        "note": entry.get("note"),
                        "plan": str(entry.get("plan") or "").strip().lower() or None,
                        "status": str(entry.get("status") or "").strip().lower() or None,
                        "account": str(entry.get("account") or "").strip() or None,
                        "expires_at": entry.get("expires_at"),
                    }
                )
            self._baseline_cache[path] = (mtime, entries)
            return entries

    def _state(self) -> Dict[str, Any]:
        """The stored state, or one seeded from the baseline when nothing is stored.

        A document this build will not read denies every caller rather than being
        partly understood: the baseline cannot express a suspension or a deletion,
        so answering from it would let a suspended caller through.
        """
        payload: Any = None
        try:
            loader = getattr(self.store, "load_with_revision", None)
            if loader is not None:
                payload, revision = loader()
            else:
                payload, revision = self.store.load_doc(), 0
            if payload is None:
                # The revision can be ahead of the document: a document that was removed,
                # or a first write that failed after the revision moved. Seeding with zero
                # there would make every write lose a race that nobody ran.
                state = self._seed()
                state[REVISION_MARKER] = revision
                return state
            state = _normalise_state(payload)
            state[REVISION_MARKER] = revision
            return state
        except StateUnreadable as exc:
            raise AccessError(
                "Access state cannot be read, so no key can be checked. %s%s"
                % (exc, self._where(payload)),
                code="not_configured",
                http_status=503,
                reason="access_state_unreadable",
            )
        except StateUnavailable as exc:
            raise AccessError(
                "Access state is unavailable, so no key can be checked. %s" % exc,
                code="not_configured",
                http_status=503,
                reason="access_state_unavailable",
            )

    def _where(self, payload: Any) -> str:
        """Which document, and what it holds: the two facts a reader needs to act."""
        path = getattr(self.store, "path", None) or getattr(self.store, "prefix", "the store")
        keys = sorted(payload) if isinstance(payload, dict) else type(payload).__name__
        return " (store %s, keys %s)" % (path, keys)

    def _seed(self) -> Dict[str, Any]:
        callers = []
        for entry in self.baseline_entries():
            callers.append(
                {
                    "id": "cal_" + entry["sha256"][:16],
                    "label": entry["label"],
                    "sha256": entry["sha256"],
                    "plan": entry["plan"] or self.plans.default_id,
                    "status": STATUS_SUSPENDED if entry["revoked"] else (
                        entry["status"] if entry["status"] in CALLER_STATUSES else STATUS_ACTIVE
                    ),
                    "created_at": entry["created_at"],
                    "note": entry["note"],
                    "origin": "baseline",
                    "account": entry.get("account"),
                    "expires_at": entry.get("expires_at"),
                }
            )
        return {"version": STATE_VERSION, "callers": callers, "requests": [],
                "revoked_digests": [], "deletions": [], "events": [], "settings": {},
                "invitations": [], "invitation_sends": [], "suppressions": []}

    def _save(self, state: Dict[str, Any]) -> None:
        revision = int(state.pop(REVISION_MARKER, 0))
        state["version"] = STATE_VERSION
        state["requests"] = _trim_requests(state.get("requests") or [])
        state["deletions"] = _trim_deletions(state.get("deletions") or [])
        try:
            writer = getattr(self.store, "compare_and_set", None)
            if writer is not None and not writer(state, revision):
                raise _StaleState()
            if writer is None:
                self.store.save_doc(state)
        except StateUnavailable as exc:
            raise AccessError(
                "The change was not saved. %s" % exc,
                code="not_configured",
                http_status=503,
                reason="access_state_unwritable",
            )

    # ------------------------------------------------------------ callers
    def _caller_from(self, record: Dict[str, Any], last_used: Optional[str]) -> Caller:
        plan = self.plans.normalise(record.get("plan")) or self.plans.default_id
        return Caller(
            id=record["id"],
            label=record["label"],
            sha256=record.get("sha256") or "",
            plan=plan,
            status=record.get("status") or STATUS_ACTIVE,
            created_at=record.get("created_at") or "",
            last_used_at=last_used,
            note=record.get("note"),
            origin=record.get("origin") or "state",
            account=record.get("account") or None,
            expires_at=record.get("expires_at") or None,
            declared=record.get("declared") if isinstance(record.get("declared"), dict) else None,
            exception=record.get("limits") if isinstance(record.get("limits"), dict) else None,
        )

    def _revoked_digests(self) -> List[str]:
        try:
            return list(self._state().get("revoked_digests") or [])
        except AccessError:
            # An unreadable state is refused by the caller above, which needs it anyway.
            return []

    def _record_for_sha(self, state: Dict[str, Any], digest: str) -> Optional[Dict[str, Any]]:
        for record in state["callers"]:
            if record.get("sha256") == digest:
                return record
        return None

    def _record_for_label(self, state: Dict[str, Any], label: str) -> Optional[Dict[str, Any]]:
        for record in state["callers"]:
            if record.get("label") == label:
                return record
        return None

    def resolve(self, digest: str) -> Optional[Caller]:
        """The caller behind a key hash, or None when this build does not know it.

        A digest this build revoked - by re-issuing the caller's key - is refused before the
        committed key file is consulted, because the file cannot know about a rotation that
        happened after it was deployed.
        """
        if digest in self._revoked_digests():
            return None
        baseline = {entry["sha256"]: entry for entry in self.baseline_entries()}
        entry = baseline.get(digest)
        if entry is not None and entry["revoked"]:
            # Same answer as an unknown key: a revoked key should not be
            # distinguishable from one that never existed.
            raise AccessError(
                "Unknown or revoked API key.", party=APP_GUARD,
                code="unauthorized",
                http_status=401,
                reason="key_revoked",
            )
        state = self._state()
        record = self._record_for_sha(state, digest)
        if record is None and entry is not None:
            # A key re-issued under an existing label is the same caller, so a
            # suspension recorded against the label still holds.
            record = self._record_for_label(state, entry["label"])
        if record is None and entry is not None:
            record = {
                "id": "cal_" + entry["sha256"][:16],
                "label": entry["label"],
                "sha256": entry["sha256"],
                "plan": entry["plan"] or self.plans.default_id,
                "status": STATUS_SUSPENDED if entry["revoked"] else STATUS_ACTIVE,
                "created_at": entry["created_at"],
                "note": entry["note"],
                "origin": "baseline",
                "account": entry.get("account"),
                "expires_at": entry.get("expires_at"),
            }
        if record is None:
            return None
        # Last-used is not fetched here: authentication must cost one state read,
        # and only the admin view needs the timestamp.
        return self._caller_from(record, None)

    def authenticate(self, presented: Any, key_store: Any = None) -> Caller:
        """Resolve a presented key to an active caller, or refuse it."""
        if key_store is None:
            key_store = self._key_store()
        if key_store is None:
            raise AccessError(
                "Tool execution is disabled on this deployment: no API key store is configured.",
                code="not_configured",
                http_status=503,
                reason="api_key_store_missing",
            )
        if not isinstance(presented, str):
            raise AccessError("Unknown or revoked API key.", party=APP_GUARD, code="unauthorized", http_status=401,
                              reason="unknown_key")
        candidate = presented.strip()
        if len(candidate) < MIN_KEY_LENGTH:
            raise AccessError("Unknown or revoked API key.", party=APP_GUARD, code="unauthorized", http_status=401,
                              reason="unknown_key")
        caller = self.resolve(hash_key(candidate))
        if caller is None:
            raise AccessError("Unknown or revoked API key.", party=APP_GUARD, code="unauthorized", http_status=401,
                              reason="unknown_key")
        if caller.status != STATUS_ACTIVE:
            raise AccessError(
                "This key is %s." % caller.status, party=APP_GUARD,
                code="unauthorized",
                http_status=403,
                reason="caller_" + caller.status,
            )
        if caller.expires_at and _is_past(caller.expires_at):
            raise AccessError(
                "This key expired on %s." % caller.expires_at, party=APP_GUARD,
                code="unauthorized",
                http_status=403,
                reason="caller_expired",
            )
        self._touch(caller)
        return caller

    def plan_limit(self, caller: Caller) -> Optional[int]:
        return self.plans.limit_for(caller.plan)

    def limits_for(self, caller: Caller, now=None) -> Dict[str, Any]:
        """The three numbers in force for this caller, and where each layer came from.

        One function answers this for the settings panel and for the admin view, so
        the two cannot disagree about what a key is allowed. A stored layer that
        cannot be read as numbers is skipped rather than allowed to refuse every
        request: the plan's numbers are always numbers, and they are the floor.
        """
        plan_record = self.plans.record_for(caller.plan) or dict(self.plans.plans[0])
        numbers: Dict[str, Any] = {}
        for exception, declared in ((caller.exception, caller.declared),
                                    (None, caller.declared),
                                    (None, None)):
            try:
                numbers = limits.resolve(plan_record, exception=exception,
                                         declared=declared, now=now)
                break
            except limits.LimitError:
                continue
        numbers["key_expires_at"] = caller.expires_at
        return numbers

    def describe(self, caller: Caller, now=None) -> Dict[str, Any]:
        """The caller row both surfaces show: identity, plan, numbers, expiry."""
        row = caller.public()
        numbers = self.limits_for(caller, now=now)
        row.update(
            {
                "plan_label": numbers.get("plan_label"),
                "rate_limit_per_minute": numbers.get("rate_limit_per_minute"),
                "daily_quota": numbers.get("daily_quota"),
                "max_concurrency": numbers.get("max_concurrency"),
                "limits_source": numbers.get("source"),
                "limits_expires_at": numbers.get("expires_at"),
                "key_expires_at": caller.expires_at,
                "exception_expired": bool(numbers.get("exception_expired")),
                "declared_reason": numbers.get("declared_reason"),
            }
        )
        return row

    def _last_used_for(self, caller_id: str) -> Optional[str]:
        try:
            return self.store.last_used_map().get(caller_id)
        except StateUnavailable:
            return None

    def _touch(self, caller: Caller) -> None:
        """Record that this caller was just seen, at most once a minute per process.

        Best effort: a failed write must not fail a scan the caller is allowed
        to run, and the state read above already proved the store answers.
        """
        moment = time.monotonic()
        with self._lock:
            last = self._touched.get(caller.id)
            if last is not None and moment - last < TOUCH_SECONDS:
                return
            self._touched[caller.id] = moment
        try:
            self.store.set_last_used(caller.id, _now())
        except StateUnavailable:
            pass

    def list_callers(self) -> List[Dict[str, Any]]:
        state = self._state()
        try:
            last_used = self.store.last_used_map()
        except StateUnavailable:
            last_used = {}
        rows: Dict[str, Dict[str, Any]] = {}
        for entry in self.baseline_entries():
            caller_id = "cal_" + entry["sha256"][:16]
            record = {
                "id": caller_id,
                "label": entry["label"],
                "sha256": entry["sha256"],
                "plan": entry["plan"] or self.plans.default_id,
                "status": STATUS_SUSPENDED if entry["revoked"] else STATUS_ACTIVE,
                "created_at": entry["created_at"],
                "note": entry["note"],
                "origin": "baseline",
                "account": entry.get("account"),
                "expires_at": entry.get("expires_at"),
            }
            rows[record["label"]] = self.describe(
                self._caller_from(record, last_used.get(caller_id))
            )
        for record in state["callers"]:
            rows[record["label"]] = self.describe(
                self._caller_from(record, last_used.get(record["id"]))
            )
        ordered = sorted(
            rows.values(),
            key=lambda row: (row.get("created_at") or "", row["label"]),
            reverse=True,
        )
        return ordered

    def _find_or_synthesise(self, state: Dict[str, Any], ident: str) -> Optional[Dict[str, Any]]:
        for record in state["callers"]:
            if record["id"] == ident or record["label"] == ident:
                return record
        for entry in self.baseline_entries():
            if entry["label"] == ident or ("cal_" + entry["sha256"][:16]) == ident:
                return {
                    "id": "cal_" + entry["sha256"][:16],
                    "label": entry["label"],
                    "sha256": entry["sha256"],
                    "plan": entry["plan"] or self.plans.default_id,
                    "status": STATUS_SUSPENDED if entry["revoked"] else STATUS_ACTIVE,
                    "created_at": entry["created_at"],
                    "note": entry["note"],
                    "origin": "baseline",
                    "account": entry.get("account"),
                    "expires_at": entry.get("expires_at"),
                }
        return None

    def _change_caller(self, ident: str, changes: Dict[str, Any], *,
                       action: Optional[str] = None, before: Any = None,
                       after: Any = None, reason: str = "",
                       actor: str = "admin") -> Dict[str, Any]:
        """One caller change and the event that records it, in one save.

        These were two saves - the change, then the event - which left a window where a
        conflict between them wrote the change with no record of it. One document, one
        revision, one write: either both land or neither does.
        """
        state = self._state()
        record = self._find_or_synthesise(state, ident)
        if record is None:
            raise AccessError("No such caller.", http_status=404, reason="caller_not_found")
        record.update(changes)
        record.setdefault("origin", "state")
        for index, existing in enumerate(state["callers"]):
            if existing["id"] == record["id"]:
                state["callers"][index] = record
                break
        else:
            state["callers"].append(record)
        row = self.describe(self._caller_from(record, self._last_used_for(record["id"])))
        if action:
            _append_event(state, action=action, record=record, before=before,
                          after=after(row) if callable(after) else after, reason=reason,
                          actor=actor)
        self._save(state)
        return row

    @atomic_write
    def reissue(self, ident: str) -> Tuple[Dict[str, Any], str]:
        """Mint a new key for an existing caller, and stop the old one resolving.

        One save: the caller's hash is replaced and the old digest joins the revoked set, so
        there is no moment where both keys work. The plaintext is returned and never stored.
        """
        state = self._state()
        record = self._find_or_synthesise(state, ident)
        if record is None:
            raise AccessError("No such caller.", http_status=404, reason="caller_not_found")
        if record.get("status") != STATUS_ACTIVE:
            raise AccessError(
                "That caller is %s. A key is issued to an active caller: reactivate it first, "
                "or approve a new request." % record.get("status"), party=APP_GUARD,
                http_status=409,
                reason="caller_" + str(record.get("status")),
            )
        plaintext = secrets.token_urlsafe(32)
        old = str(record.get("sha256") or "").strip().lower()
        revoked = [item for item in (state.get("revoked_digests") or []) if item]
        if old and old not in revoked:
            revoked.append(old)
        state["revoked_digests"] = revoked
        record["sha256"] = hash_key(plaintext)
        record.setdefault("origin", "state")
        record["reissued_at"] = _now()
        for index, existing in enumerate(state["callers"]):
            if existing["id"] == record["id"]:
                state["callers"][index] = record
                break
        else:
            state["callers"].append(record)
        _append_event(state, action=EVENT_KEY_REISSUED, record=record,
                      before={"key": "the previous key"}, after={"key": "a new key"},
                      reason="a key was re-issued for this caller; the previous one stops "
                             "resolving on its next request",
                      actor="admin")
        self._save(state)
        return self.describe(self._caller_from(record, None)), plaintext

    @atomic_write
    def set_plan(self, ident: str, plan: Any) -> Dict[str, Any]:
        normalised = self.plans.normalise(plan)
        if normalised is None:
            raise AccessError(
                "Unknown plan %r. This build knows: %s."
                % (plan, ", ".join(self.plans.ids()) or "none"),
                http_status=400,
                reason="unknown_plan",
            )
        state = self._state()
        record = self._find_or_synthesise(state, ident)
        if record is None:
            raise AccessError("No such caller.", http_status=404, reason="caller_not_found")
        before = str(record.get("plan") or "").strip() or None
        return self._change_caller(
            ident, {"plan": normalised}, action=EVENT_PLAN_CHANGED,
            before={"plan": before},
            after=lambda row: {"plan": normalised,
                               "rate_limit_per_minute": row.get("rate_limit_per_minute"),
                               "daily_quota": row.get("daily_quota"),
                               "max_concurrency": row.get("max_concurrency")},
            reason="the plan decides the numbers this key runs under")

    @atomic_write
    def suspend(self, ident: str) -> Dict[str, Any]:
        return self._change_caller(
            ident, {"status": STATUS_SUSPENDED}, action=EVENT_SUSPENDED,
            before={"status": STATUS_ACTIVE}, after={"status": STATUS_SUSPENDED},
            reason="refuses this key on its next request")

    @atomic_write
    def reactivate(self, ident: str) -> Dict[str, Any]:
        state = self._state()
        record = self._find_or_synthesise(state, ident)
        if record is None:
            raise AccessError("No such caller.", http_status=404, reason="caller_not_found")
        for entry in self.baseline_entries():
            if entry["label"] == record["label"] and entry["revoked"]:
                raise AccessError(
                    "This caller is revoked in the committed key file. Issue a new key "
                    "with scripts/add_key.py instead of reactivating it.", party=APP_GUARD,
                    http_status=409,
                    reason="revoked_in_file",
                )
        return self._change_caller(
            ident, {"status": STATUS_ACTIVE}, action=EVENT_REACTIVATED,
            before={"status": STATUS_SUSPENDED}, after={"status": STATUS_ACTIVE},
            reason="the caller may present its key again")

    # ------------------------------------------------------------ limits
    @atomic_write
    def set_limits(self, ident: str, payload: Any, actor: str = "admin") -> Dict[str, Any]:
        """Declare temporary numbers for one caller, with a reason and an end date.

        This is the only way to give a key more than its plan's numbers, and it is
        temporary by construction: the numbers, a sentence saying why, and the day it
        stops applying. A null in any field is refused, because an exception with an
        unset ceiling would be the same undefined limit it was meant to replace.
        """
        declared = limits.validate_exception(payload)
        state = self._state()
        record = self._find_or_synthesise(state, ident)
        if record is None:
            raise AccessError("No such caller.", http_status=404, reason="caller_not_found")
        before = record.get("limits") if isinstance(record.get("limits"), dict) else None
        record["limits"] = declared
        record.setdefault("origin", "state")
        _put_record(state, record)
        _append_event(state, action=EVENT_EXCEPTION_GRANTED, record=record, before=before,
                      after=declared, reason=declared["reason"], actor=actor)
        self._save(state)
        return self.describe(self._caller_from(record, self._last_used_for(record["id"])))

    @atomic_write
    def clear_limits(self, ident: str, reason: str = "", actor: str = "admin") -> Dict[str, Any]:
        """Drop an exception. The plan's numbers are in force again on the next request."""
        state = self._state()
        record = self._find_or_synthesise(state, ident)
        if record is None:
            raise AccessError("No such caller.", http_status=404, reason="caller_not_found")
        before = record.pop("limits", None)
        if before is None:
            raise AccessError("That caller holds no exception.", http_status=409,
                              reason="no_exception")
        record.setdefault("origin", "state")
        _put_record(state, record)
        _append_event(state, action=EVENT_LIMITS_CLEARED, record=record, before=before,
                      after={"source": limits.SOURCE_PLAN},
                      reason=reason or "the exception was withdrawn", actor=actor)
        self._save(state)
        return self.describe(self._caller_from(record, self._last_used_for(record["id"])))

    def events(self, limit: int = 100) -> List[Dict[str, Any]]:
        """The newest events first. What changed, from what, to what, and why."""
        state = self._state()
        events = list(state.get("events") or [])
        return list(reversed(events))[:max(1, int(limit))]

    @atomic_write
    def migrate_null_limits(self, now=None) -> Dict[str, Any]:
        """Give every key that carried a null ceiling an explicit number, and say so.

        Two shapes are converted: a record that stored a null in its numbers, and a
        record on a plan whose committed declaration was null (``LEGACY_NULL_PLANS``),
        which is every key that was on the free plan when this build shipped. Each
        conversion writes an event naming the caller, the numbers before and after and
        the reason. A second run finds nothing to convert and writes nothing.
        """
        moment = now or limits.utcnow()
        state = self._state()
        changed: List[Dict[str, Any]] = []
        for record in state["callers"]:
            plan_id = self.plans.normalise(record.get("plan")) or self.plans.default_id
            plan_record = self.plans.record_for(plan_id) or dict(self.plans.plans[0])
            numbers = {name: int(plan_record[name]) for name in limits.FIELDS}
            declared = record.get("declared") if isinstance(record.get("declared"), dict) else None
            exception = record.get("limits") if isinstance(record.get("limits"), dict) else None
            nulls: List[str] = []
            if declared is not None:
                nulls = [name for name in limits.FIELDS if declared.get(name) is None]
            elif exception is not None:
                nulls = [name for name in limits.FIELDS if exception.get(name) is None]
            elif record.get("rate_limit_per_minute", "absent") is None:
                nulls = ["rate_limit_per_minute"]
            elif declared is None and exception is None and plan_id in LEGACY_NULL_PLANS:
                nulls = list(limits.FIELDS)
            if not nulls:
                continue
            if exception is not None and nulls:
                record.pop("limits", None)
            record["declared"] = dict(
                numbers,
                reason=(
                    "This key's ceiling was null: %s declared no number, and null has no "
                    "defined meaning, so the numbers are written down explicitly (%d requests "
                    "a minute, %d costly operations a day, %d at a time)."
                    % (plan_id, numbers["rate_limit_per_minute"], numbers["daily_quota"],
                       numbers["max_concurrency"])
                ),
                since=limits.format_utc(moment),
                source="migration",
            )
            record.pop("rate_limit_per_minute", None)
            record.setdefault("origin", "state")
            _put_record(state, record)
            before = {name: None for name in limits.FIELDS}
            _append_event(state, action=EVENT_LIMITS_DECLARED, record=record, before=before,
                          after=numbers,
                          reason="a null ceiling has no defined meaning; the number is now "
                                 "written down",
                          actor="system")
            changed.append({"caller": record["label"], "caller_id": record["id"],
                            "before": before, "after": numbers})
        if changed:
            self._save(state)
        return {"changed": changed, "count": len(changed)}

    # ------------------------------------------------------------ requests
    @atomic_write
    def submit_request(
        self, name: Any, email: Any, use_case: Any, address_hash: Optional[str] = None
    ) -> Dict[str, Any]:
        """Record a request. This never issues a key and never runs anything."""
        fields = normalise_request_fields(name, email, use_case)
        state = self._state()
        pending = [item for item in state["requests"] if item["status"] == REQUEST_PENDING]
        if address_hash and sum(
            1 for item in pending if item.get("address_hash") == address_hash
        ) >= MAX_PENDING_PER_ADDRESS:
            raise AccessError(
                "Too many pending requests from this address.", party=APP_GUARD,
                code="rate_limited",
                http_status=429,
                reason="too_many_pending_requests",
            )
        duplicate = any(
            (item.get("email") or "").lower() == fields["email"] for item in pending
        )
        if duplicate:
            # Answer exactly as a new request would: whether an address already
            # asked is not something the public form should confirm.
            return {"received": True}
        record = {
                "id": new_id("req_"),
                "name": fields["name"],
                "email": fields["email"],
                "use_case": fields["use_case"],
                "status": REQUEST_PENDING,
                "created_at": _now(),
                "decided_at": None,
                "decided_note": None,
                "caller_id": None,
                "address_hash": address_hash,
                "notification": None,
        }
        state["requests"].append(record)
        self._save(state)
        # The request is saved before anything is attempted with it, and the record
        # travels back so the caller can announce it. The public answer stays the same
        # shape: what the visitor is told does not depend on the announcement.
        return {"received": True, "request": record}

    # ------------------------------------------------------------ settings
    def setting(self, name: str) -> Optional[str]:
        """One runtime setting, from the same document as the requests.

        The pilot store keeps its settings beside its requests; this is the same
        idea in the access document, so a value the owner saved on the page survives
        a redeploy exactly the way a caller record does.
        """
        try:
            value = (self._state().get("settings") or {}).get(name)
        except AccessError:
            return None
        return None if value is None else str(value)

    @atomic_write
    def set_setting(self, name: str, value: Any) -> None:
        state = self._state()
        settings = dict(state.get("settings") or {})
        settings[str(name)] = value
        state["settings"] = settings
        self._save(state)

    # ------------------------------------------------------------ invitations
    def invitations(self) -> List[Dict[str, Any]]:
        """Newest first, as the page reads them."""
        return _newest_first(list(self._state().get("invitations") or []))

    def invitation(self, invitation_id: str) -> Dict[str, Any]:
        for entry in self._state().get("invitations") or []:
            if entry["id"] == invitation_id:
                return entry
        raise AccessError("No such invitation.", http_status=404, reason="invitation_not_found")

    def invitation_by_digest(self, digest: str) -> Optional[Dict[str, Any]]:
        """The invitation whose token hashes to this digest, compared without early exit."""
        found = None
        for entry in self._state().get("invitations") or []:
            if hmac.compare_digest(entry.get("digest") or "", digest):
                found = entry
        return found

    @atomic_write
    def add_invitation(self, record: Dict[str, Any]) -> Dict[str, Any]:
        state = self._state()
        state.setdefault("invitations", []).append(record)
        self._save(state)
        return record

    @atomic_write
    def update_invitation(self, invitation_id: str, **fields: Any) -> Dict[str, Any]:
        state = self._state()
        for entry in state.get("invitations") or []:
            if entry["id"] == invitation_id:
                entry.update(fields)
                self._save(state)
                return entry
        raise AccessError("No such invitation.", http_status=404, reason="invitation_not_found")

    @atomic_write
    def claim_invitation(self, invitation_id: str) -> Optional[Dict[str, Any]]:
        """Spend an invitation, in one read-and-write. None means somebody else already did.

        The transition is the lock: a redemption that loses the race gets None here rather
        than a second key, so single use does not depend on the order two requests arrive.
        """
        state = self._state()
        for entry in state.get("invitations") or []:
            if entry["id"] != invitation_id:
                continue
            if entry.get("status") in (INVITE_REDEEMED, INVITE_REVOKED):
                return None
            entry["status"] = INVITE_REDEEMED
            entry["redeemed_at"] = _now()
            self._save(state)
            return entry
        return None

    @atomic_write
    def request_from_invitation(self, name: Any, email: Any, invitation_id: str) -> Dict[str, Any]:
        """The pending request a redemption becomes, so the caller has a recorded origin."""
        fields = normalise_request_fields(name, email, "invited from the admin page")
        state = self._state()
        record = {
            "id": new_id("req_"),
            "name": fields["name"],
            "email": fields["email"],
            "use_case": fields["use_case"],
            "status": REQUEST_PENDING,
            "created_at": _now(),
            "decided_at": None,
            "decided_note": None,
            "caller_id": None,
            "address_hash": None,
            "notification": None,
            "origin": "invitation:" + str(invitation_id),
        }
        state["requests"].append(record)
        self._save(state)
        return record

    # ------------------------------------------------------------ the send caps
    def invitation_sends(self) -> List[Dict[str, Any]]:
        """Every send that counts against a cap, newest first."""
        return _newest_first(list(self._state().get(INVITATION_SENDS) or []))

    def suppressions(self) -> List[Dict[str, Any]]:
        return _newest_first(list(self._state().get(SUPPRESSIONS) or []))

    def is_suppressed(self, address: Any) -> bool:
        wanted = normalise_address(address)
        if not wanted:
            return False
        return any(item.get("email") == wanted for item in self._state().get(SUPPRESSIONS) or [])

    def _check_invitation_caps(self, state: Dict[str, Any], address: Any) -> None:
        """Refuse a send that would pass either window, naming the wait.

        Read inside the write that would record the send, so two requests cannot both
        count the same allowance and both pass.
        """
        wanted = normalise_address(address)
        moment = time.time()
        sends = list(state.get(INVITATION_SENDS) or [])
        day = [item for item in sends
               if float(item.get("epoch") or 0) > moment - INVITATION_DAY_SECONDS]
        if len(day) >= MAX_INVITATION_SENDS_PER_DAY:
            oldest = min(float(item.get("epoch") or 0) for item in day)
            wait = int(oldest + INVITATION_DAY_SECONDS - moment) + 1
            raise AccessError(
                "That is the %dth invitation in twenty-four hours, which is the limit this "
                "deployment sends. Try again in %d minutes." % (MAX_INVITATION_SENDS_PER_DAY,
                                                               max(1, wait // 60)),
                party=APP_GUARD, code="rate_limited", http_status=429,
                reason="invitation_cap_daily",
                detail={"retry_after_seconds": max(1, wait),
                        "limit": MAX_INVITATION_SENDS_PER_DAY, "window_seconds":
                        INVITATION_DAY_SECONDS})
        same = [item for item in sends
                if item.get("email") == wanted
                and float(item.get("epoch") or 0) > moment - INVITATION_ADDRESS_WINDOW_SECONDS]
        if len(same) >= MAX_INVITATION_SENDS_PER_ADDRESS:
            oldest = min(float(item.get("epoch") or 0) for item in same)
            wait = int(oldest + INVITATION_ADDRESS_WINDOW_SECONDS - moment) + 1
            raise AccessError(
                "That address has had %d invitations in seven days, which is the limit. "
                "Try again in %d hours, or ask them directly."
                % (MAX_INVITATION_SENDS_PER_ADDRESS, max(1, wait // 3600)),
                party=APP_GUARD, code="rate_limited", http_status=429,
                reason="invitation_cap_recipient",
                detail={"retry_after_seconds": max(1, wait),
                        "limit": MAX_INVITATION_SENDS_PER_ADDRESS,
                        "window_seconds": INVITATION_ADDRESS_WINDOW_SECONDS})

    def _record_invitation_send(self, state: Dict[str, Any], record: Dict[str, Any],
                                kind: str) -> None:
        """Count one send. A resend counts exactly like a mint, because it is one."""
        moment = time.time()
        sends = list(state.get(INVITATION_SENDS) or [])
        sends.append({"email": normalise_address(record.get("email")),
                      "invitation": record.get("id"), "kind": kind,
                      "at": _now(), "epoch": moment,
                      "by": record.get("invited_by") or "admin"})
        state[INVITATION_SENDS] = sends[-MAX_INVITATION_SENDS_KEPT:]

    @atomic_write
    def create_invitation(self, record: Dict[str, Any], kind: str = "mint") -> Dict[str, Any]:
        """Store one invitation and count its send, in one write.

        The suppression check, both caps and the record land together: an invitation that
        was refused leaves no record, and one that is stored has been counted.
        """
        state = self._state()
        if self.is_suppressed_in(state, record.get("email")):
            raise AccessError(
                "That address asked not to be invited, so nothing was sent. A suppression "
                "is permanent until it is removed from the state document.",
                http_status=409, reason="recipient_suppressed",
                detail={"email": normalise_address(record.get("email"))})
        self._check_invitation_caps(state, record.get("email"))
        state.setdefault("invitations", []).append(record)
        self._record_invitation_send(state, record, kind)
        self._save(state)
        return record

    @atomic_write
    def replace_invitation(self, old_id: str, record: Dict[str, Any],
                           kind: str = "resend") -> Dict[str, Any]:
        """Rotate an invitation: the old one dies and the new one is counted, in one write."""
        state = self._state()
        if self.is_suppressed_in(state, record.get("email")):
            raise AccessError(
                "That address asked not to be invited, so nothing was sent.",
                http_status=409, reason="recipient_suppressed",
                detail={"email": normalise_address(record.get("email"))})
        self._check_invitation_caps(state, record.get("email"))
        replaced = False
        for entry in state.get("invitations") or []:
            if entry.get("id") == old_id:
                entry["status"] = INVITE_REVOKED
                entry["revoked_at"] = _now()
                entry["note"] = "replaced by " + str(record.get("id"))
                replaced = True
        if not replaced:
            raise AccessError("No such invitation.", http_status=404,
                              reason="invitation_not_found")
        state.setdefault("invitations", []).append(record)
        self._record_invitation_send(state, record, kind)
        self._save(state)
        return record

    def is_suppressed_in(self, state: Dict[str, Any], address: Any) -> bool:
        wanted = normalise_address(address)
        if not wanted:
            return False
        return any(item.get("email") == wanted
                   for item in state.get(SUPPRESSIONS) or [])

    @atomic_write
    def suppress(self, address: Any, source: str = "unsubscribe") -> Dict[str, Any]:
        """Record that an address asked not to be invited again."""
        wanted = normalise_address(address)
        if not wanted:
            raise AccessError("That is not an address, so nothing was suppressed.",
                              http_status=400, reason="destination_invalid")
        state = self._state()
        existing = [item for item in state.get(SUPPRESSIONS) or []
                    if item.get("email") == wanted]
        if existing:
            return existing[0]
        record = {"email": wanted, "at": _now(), "source": str(source or "unsubscribe")[:40]}
        state.setdefault(SUPPRESSIONS, []).append(record)
        self._save(state)
        return record

    @atomic_write
    def redeem_invitation(self, invitation_id: str) -> Dict[str, Any]:
        """Spend an invitation and issue the key it makes, in one write.

        Claim, request, caller and key land together: there is no state where the link is
        spent and the person has nothing, and no state where two redemptions both succeed.
        """
        state = self._state()
        entry = None
        for item in state.get("invitations") or []:
            if item.get("id") == invitation_id:
                entry = item
                break
        if entry is None:
            raise AccessError("No such invitation.", http_status=404,
                              reason="invitation_unknown")
        if entry.get("status") == INVITE_REDEEMED:
            raise AccessError("That invitation has already been used.", http_status=409,
                              reason="invitation_redeemed")
        if entry.get("status") == INVITE_REVOKED:
            raise AccessError("That invitation was withdrawn before it was used.",
                              http_status=410, reason="invitation_revoked")
        expires = str(entry.get("expires_at") or "")
        if expires and _seconds_until(expires) <= 0:
            raise AccessError("That invitation has expired.", http_status=410,
                              reason="invitation_expired")
        entry["status"] = INVITE_REDEEMED
        entry["redeemed_at"] = _now()
        # An invitation may carry no name; the request still needs one, and the local part
        # of the address is the honest fallback rather than an empty field.
        address = str(entry.get("email") or "")
        fallback_name = address.split("@")[0] if "@" in address else address
        fields = normalise_request_fields(entry.get("name") or fallback_name,
                                          address, "invited from the admin page")
        request = {
            "id": new_id("req_"),
            "name": fields["name"],
            "email": fields["email"],
            "use_case": fields["use_case"],
            "status": REQUEST_PENDING,
            "created_at": _now(),
            "decided_at": None,
            "decided_note": None,
            "caller_id": None,
            "address_hash": None,
            "notification": None,
            "origin": "invitation:" + str(invitation_id),
        }
        state["requests"].append(request)
        row, plaintext = self._approve_into(
            state, request["id"], note="redeemed invitation " + str(invitation_id))
        entry["caller_id"] = row.get("id")
        self._save(state)
        return {"caller": row, "key": plaintext, "invitation": dict(entry)}

    def request(self, request_id: str) -> Dict[str, Any]:
        """One request by id, as stored. A missing id is a 404, not an empty record."""
        return self._request(self._state(), request_id)

    @atomic_write
    def record_notification(self, request_id: str, notification: Dict[str, Any]) -> Dict[str, Any]:
        """Keep the announcement's state on its request, and return the request."""
        state = self._state()
        record = self._request(state, request_id)
        record["notification"] = dict(notification or {})
        self._save(state)
        return record

    def list_requests(self) -> List[Dict[str, Any]]:
        """Pending first, newest first inside each group."""
        state = self._state()
        requests = list(state["requests"])
        pending = [item for item in requests if item["status"] == REQUEST_PENDING]
        decided = [item for item in requests if item["status"] != REQUEST_PENDING]
        return _newest_first(pending) + _newest_first(decided)

    def _request(self, state: Dict[str, Any], request_id: str) -> Dict[str, Any]:
        for item in state["requests"]:
            if item["id"] == request_id:
                return item
        raise AccessError("No such request.", http_status=404, reason="request_not_found")

    @atomic_write
    def approve(
        self,
        request_id: str,
        label: Optional[str] = None,
        plan: Optional[str] = None,
        note: Optional[str] = None,
        expires_at: Optional[str] = None,
        account: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], str]:
        """Turn a pending request into a caller and return its key, once."""
        state = self._state()
        row, plaintext = self._approve_into(
            state, request_id, label=label, plan=plan, note=note, expires_at=expires_at,
            account=account)
        self._save(state)
        return row, plaintext

    def _approve_into(
        self,
        state: Dict[str, Any],
        request_id: str,
        label: Optional[str] = None,
        plan: Optional[str] = None,
        note: Optional[str] = None,
        expires_at: Optional[str] = None,
        account: Optional[str] = None,
    ) -> Tuple[Dict[str, Any], str]:
        """The change itself, against a document the caller already holds and will save.

        Split out so a redemption can approve the request it just created inside the same
        write: one document, one revision, one save, no window where the request exists
        approved and the caller does not.
        """
        plan_id = self.plans.normalise(plan or self.plans.default_id)
        if plan_id is None:
            raise AccessError(
                "Unknown plan %r. This build knows: %s."
                % (plan, ", ".join(self.plans.ids()) or "none"),
                http_status=400,
                reason="unknown_plan",
            )
        request = self._request(state, request_id)
        if request["status"] != REQUEST_PENDING:
            raise AccessError(
                "That request is already %s." % request["status"],
                http_status=409,
                reason="request_already_decided",
            )
        candidate = str(label or "").strip().lower() or default_label(request.get("email") or "")
        if not LABEL_RE.match(candidate):
            raise AccessError(
                "A label is 1-48 characters: lowercase letters, digits, dot, dash, underscore.",
                http_status=400,
                reason="invalid_label",
            )
        taken = {entry["label"] for entry in self.baseline_entries()}
        taken.update(record["label"] for record in state["callers"])
        if candidate in taken:
            raise AccessError(
                "A caller labelled %s already exists; choose another label." % candidate,
                http_status=409,
                reason="label_taken",
            )
        expiry = None
        if expires_at is not None:
            try:
                expiry = limits.parse_end_date(expires_at)
            except limits.LimitError as exc:
                raise AccessError(str(exc), http_status=400, reason="invalid_expiry")
        plaintext = secrets.token_urlsafe(32)
        caller = {
            "id": new_id("cal_"),
            "label": candidate,
            "sha256": hash_key(plaintext),
            "plan": plan_id,
            "status": STATUS_ACTIVE,
            "created_at": _now(),
            "note": note or ("approved from request %s" % request_id),
            "origin": "state",
            "account": str(account or "").strip() or None,
            "expires_at": expiry,
        }
        state["callers"].append(caller)
        request.update(
            {
                "status": REQUEST_APPROVED,
                "decided_at": _now(),
                "decided_note": note,
                "caller_id": caller["id"],
            }
        )
        _append_event(state, action=EVENT_APPROVED, record=caller, before=None,
                      after={"plan": plan_id, "expires_at": expiry},
                      reason="a request was approved and one key was issued, shown once",
                      actor="admin")
        return self.describe(self._caller_from(caller, None)), plaintext

    @atomic_write
    def reject(self, request_id: str, note: Optional[str] = None) -> Dict[str, Any]:
        state = self._state()
        request = self._request(state, request_id)
        if request["status"] != REQUEST_PENDING:
            raise AccessError(
                "That request is already %s." % request["status"],
                http_status=409,
                reason="request_already_decided",
            )
        request.update(
            {"status": REQUEST_REJECTED, "decided_at": _now(), "decided_note": note}
        )
        self._save(state)
        return dict(request)

    # ------------------------------------------------------------ deletion
    def _tombstone(self, state: Dict[str, Any], object_kind: str,
                   actor: Optional[str], moment: Optional[str] = None) -> Dict[str, Any]:
        """The record a deletion leaves: when, who, and what kind of object.

        Three facts, and deliberately nothing else. Not the object's id, because
        an id is the thread that leads back to the person the delete was asked
        to remove; not the label, the name, the address or the key.
        """
        record = {
            "id": new_id("del_"),
            "at": moment or _now(),
            "actor": str(actor or "").strip() or DELETION_ACTOR,
            "object": object_kind,
        }
        state.setdefault("deletions", []).append(record)
        return record

    @atomic_write
    def delete_request(self, request_id: str, actor: Optional[str] = None) -> Dict[str, Any]:
        """Remove one access request, whatever its status, and leave a record of it.

        The name, the address, the use case and the address hash go with the
        record. A request that is not there answers 404 rather than a failure:
        deleting a record twice is not an error worth a 500.
        """
        state = self._state()
        if not any(item["id"] == request_id for item in state["requests"]):
            raise AccessError(
                "No such request.",
                code="not_found",
                http_status=404,
                reason="request_not_found",
            )
        state["requests"] = [item for item in state["requests"] if item["id"] != request_id]
        moment = _now()
        deletion = self._tombstone(state, "request", actor, moment)
        _append_event(
            state, action=EVENT_DELETED, record=None, at=moment,
            before={"object": "request"},
            after={"object": "request", "count": 1},
            reason="an access request was deleted, and the name, address and use case "
                   "went with it",
            actor=deletion["actor"],
        )
        # One save: the removal, the deletion record and the event land together or
        # not at all, so there is no deletion without a record of it and no record of
        # a deletion that did not happen.
        self._save(state)
        audit.record_admin_action(action="delete", actor=deletion["actor"],
                                  object_kind="request")
        return {"deleted": True, "object": "request", "deletion": deletion}

    @atomic_write
    def delete_caller(self, ident: str, actor: Optional[str] = None) -> Dict[str, Any]:
        """Revoke the caller's key and remove the caller, in one save.

        The key is revoked before the record goes, in the same write: the digest
        joins the revoked set and the caller leaves the document together, so
        there is no moment and no half-failure in which the caller is gone and
        its key still resolves. A caller whose key is live is therefore not
        refused - it is revoked and deleted, and the answer says the key was
        revoked.

        A caller that comes from the committed key file is refused. Its key is
        in the file, so deleting the runtime record would leave the key working
        and the caller back on the next read; that is the one delete that could
        leave a live key behind, and it is the one that is not offered.
        """
        state = self._state()
        record = self._find_or_synthesise(state, ident)
        if record is None:
            raise AccessError(
                "No such caller.",
                code="not_found",
                http_status=404,
                reason="caller_not_found",
            )
        in_file = record.get("origin") == "baseline" or any(
            entry["label"] == record["label"] for entry in self.baseline_entries()
        )
        if in_file:
            raise AccessError(
                "%s is issued from config/api_keys.json, not from the admin view. "
                "Deleting it here would leave the file's key working; revoke it with "
                "scripts/add_key.py and commit." % record["label"],
                http_status=409,
                reason="caller_in_baseline",
            )
        digest = str(record.get("sha256") or "").strip().lower()
        revoked = [item for item in (state.get("revoked_digests") or []) if item]
        if digest and digest not in revoked:
            revoked.append(digest)
        state["revoked_digests"] = revoked
        state["callers"] = [item for item in state["callers"] if item["id"] != record["id"]]
        moment = _now()
        deletion = self._tombstone(state, "caller", actor, moment)
        _append_event(
            state, action=EVENT_DELETED, record=None, at=moment,
            before={"object": "caller"},
            after={"object": "caller", "count": 1, "key_revoked": bool(digest)},
            reason="a caller was deleted; its key was revoked in the same save",
            actor=deletion["actor"],
        )
        self._save(state)
        audit.record_admin_action(action="delete", actor=deletion["actor"],
                                  object_kind="caller")
        return {
            "deleted": True,
            "object": "caller",
            "key_revoked": bool(digest),
            "deletion": deletion,
        }

    def list_deletions(self) -> List[Dict[str, Any]]:
        """What deletions left behind, newest first: when, who, what kind.

        Newest first by the order they were written, not by the clock: two
        deletions inside the same millisecond must still have a fixed order.
        """
        return list(reversed(self._state().get("deletions") or []))

    # ------------------------------------------------------------ reporting
    def summary(self) -> Dict[str, Any]:
        """What /api/health may say about access: counts of requests, and nothing else.

        It used to name the state store and the plans. The store is operational
        detail about this deployment, and a plan list is a product page, neither
        of which is a count about access. What an operator needs from a public
        health check is whether requests are piling up.
        """
        counts = {"pending": 0, "approved": 0, "rejected": 0}
        try:
            for request in self.list_requests():
                status = str(request.get("status") or "").lower()
                if status in counts:
                    counts[status] += 1
        except Exception:  # noqa: BLE001 - a broken store must not break health
            return {"access_requests": None}
        return {"access_requests": counts}


def _is_past(value: Any, now=None) -> bool:
    """Whether a recorded expiry has passed. An unreadable one counts as passed.

    Fail closed: an expiry nobody can read is not evidence that the key may still be
    used, and a key that outlives its end date because of a typo is the failure this
    check exists to prevent.
    """
    if not isinstance(value, str) or not value.strip():
        return True
    text = value.strip()
    moment = now or limits.utcnow()
    try:
        # An expiry is a day: a key that ends on the 24th works through the 24th, UTC,
        # which is the same calendar the quota resets on.
        return datetime.date.fromisoformat(text[:10]) < moment.astimezone(limits.UTC).date()
    except ValueError:
        return True


def _put_record(state: Dict[str, Any], record: Dict[str, Any]) -> None:
    """Write one caller record into the document, replacing it where it already sits."""
    for index, existing in enumerate(state["callers"]):
        if existing["id"] == record["id"]:
            state["callers"][index] = record
            return
    state["callers"].append(record)


def _append_event(state: Dict[str, Any], *, action: str, record: Optional[Dict[str, Any]],
                  before: Any = None, after: Any = None, reason: str = "",
                  actor: str = "admin", at: Optional[str] = None) -> Dict[str, Any]:
    """One line in the append-only event list, in the same document as the change.

    Written before the document is saved, so a change and its record land together or
    not at all: an audit line about a change that was never saved, or a change with no
    line, would each be worse than the write failing outright.
    """
    if action not in EVENT_ACTIONS:
        raise ValueError("unknown event action %r" % (action,))
    event = {
        "id": new_id("evt_"),
        # One reading of the clock, passed in when the caller has already read it:
        # a deletion and its event must name the same instant, not two a millisecond
        # apart that a reader would have to decide between.
        "at": at or _now(),
        "action": action,
        # A deletion's event names the kind of object and how many went, and nothing
        # about the person: a label here would be the record the deletion removed.
        "caller": (record or {}).get("label"),
        "caller_id": (record or {}).get("id"),
        "before": before,
        "after": after,
        "reason": reason,
        "actor": actor,
    }
    events = state.setdefault("events", [])
    events.append(event)
    del events[:-MAX_EVENTS]
    return event


def _newest_first(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(items, key=lambda item: item.get("created_at") or "", reverse=True)


def _trim_deletions(deletions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Keep the newest MAX_DELETIONS records. A deletion record is small and permanent."""
    if len(deletions) <= MAX_DELETIONS:
        return deletions
    ordered = sorted(deletions, key=lambda item: item.get("at") or "")
    return ordered[-MAX_DELETIONS:]


def _trim_requests(requests: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Keep the newest MAX_REQUESTS, dropping decided ones before pending ones.

    A pending request is somebody waiting for an answer, so a flood of them
    must not push an older pending one out. Decided records go first.
    """
    if len(requests) <= MAX_REQUESTS:
        return requests
    pending = [item for item in requests if item["status"] == REQUEST_PENDING]
    decided = [item for item in requests if item["status"] != REQUEST_PENDING]
    room = max(0, MAX_REQUESTS - len(pending))
    kept = _newest_first(decided)[:room] + pending
    return sorted(kept, key=lambda item: item.get("created_at") or "")
