# -*- coding: utf-8 -*-
"""The private signed channel between the app and the execution worker.

The worker runs untrusted input inside a container. It is not reachable from the
internet, and it does not accept work from anyone who can open a socket: it
authenticates itself to the app, and the app authenticates itself to the worker,
with a shared secret neither side sends. What crosses is a signature over the
request, so a captured request cannot be replayed and a captured body cannot be
altered.

The shape of the signature
--------------------------
`HMAC-SHA256(secret, METHOD + "\\n" + PATH + "\\n" + TIMESTAMP + "\\n" + NONCE + "\\n" + SHA256(body))`

Five parts, and each one is there for a reason:

  * the method and the path, so a signature for `claim` cannot be replayed on
    `complete`;
  * the timestamp, so a signature expires: a replay window of
    `MAX_SKEW_SECONDS` is the whole of its life;
  * the nonce, so two requests in the same second are still distinguishable, and
    a replayed one is refused by the nonce store rather than by the clock alone;
  * the body hash, so the signature covers what was said and not only who said it.

The secret is never logged, never returned in an error, and compared with
`hmac.compare_digest`. A deployment without `ARSENAL_WORKER_SECRET` has no worker
channel at all: every signed route answers `not_configured`, which is the safe
direction - a channel that cannot authenticate is a channel that does not exist.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import time
from typing import Any, Dict, Optional, Tuple

SECRET_ENV = "ARSENAL_WORKER_SECRET"
MAX_SKEW_SECONDS = 300

SIGNATURE_HEADER = "X-Arsenal-Worker-Signature"
TIMESTAMP_HEADER = "X-Arsenal-Worker-Timestamp"
NONCE_HEADER = "X-Arsenal-Worker-Nonce"
WORKER_HEADER = "X-Arsenal-Worker-Id"


class ChannelRefused(Exception):
    """A request on the channel that must not be answered."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(detail or reason)
        self.reason = reason
        self.detail = detail


def secret() -> Optional[str]:
    value = (os.environ.get(SECRET_ENV) or "").strip()
    return value or None


def configured() -> bool:
    return secret() is not None


def _digest(body: bytes) -> str:
    return hashlib.sha256(body or b"").hexdigest()


def canonical(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    return ("%s\n%s\n%s\n%s\n%s" % (
        (method or "").upper(), path or "/", str(timestamp), str(nonce), _digest(body),
    )).encode("utf-8")


def sign(method: str, path: str, timestamp: str, nonce: str, body: bytes,
         *, key: Optional[str] = None) -> str:
    key = key or secret()
    if not key:
        raise ChannelRefused("not_configured", "%s is not set" % SECRET_ENV)
    return hmac.new(key.encode("utf-8"), canonical(method, path, timestamp, nonce, body),
                    hashlib.sha256).hexdigest()


def headers(method: str, path: str, body: bytes, *, worker_id: str = "",
            key: Optional[str] = None, now: Optional[int] = None) -> Dict[str, str]:
    """The headers a worker (or the app) sends for one request."""
    stamp = str(int(now if now is not None else time.time()))
    nonce = os.urandom(16).hex()
    return {
        TIMESTAMP_HEADER: stamp,
        NONCE_HEADER: nonce,
        SIGNATURE_HEADER: sign(method, path, stamp, nonce, body, key=key),
        WORKER_HEADER: worker_id or "worker",
        "Content-Type": "application/json",
    }


def configured() -> bool:
    """Whether this deployment has a signed-channel secret at all.

    A deployment with none cannot verify a single worker request, so its worker routes
    are closed - and that is a configuration defect that belongs at startup and in the
    health check, not something each request discovers for itself and reports as a
    refusal a caller could have caused.
    """
    return bool(os.environ.get(SECRET_ENV, "").strip())


def verify(method: str, path: str, headers_map: Dict[str, str], body: bytes,
           *, key: Optional[str] = None, now: Optional[int] = None,
           seen_nonce: Optional[Any] = None) -> Tuple[bool, Dict[str, Any]]:
    """Check one request. Returns (accepted, what was wrong if not).

    `seen_nonce` is a callable that records a nonce and returns True when it has
    been seen before; the queue's nonce store is what a deployment passes here.
    Without it the timestamp window is the only replay defence, and this says so
    rather than pretending otherwise.
    """
    key = key or secret()
    if not key:
        return False, {"reason": "not_configured", "detail": "%s is not set" % SECRET_ENV}
    lowered = {str(name).lower(): value for name, value in (headers_map or {}).items()}
    stamp = lowered.get(TIMESTAMP_HEADER.lower())
    nonce = lowered.get(NONCE_HEADER.lower())
    given = lowered.get(SIGNATURE_HEADER.lower())
    if not stamp or not nonce or not given:
        return False, {"reason": "unsigned", "detail": "the channel headers are missing"}
    try:
        age = abs(int(now if now is not None else time.time()) - int(stamp))
    except (TypeError, ValueError):
        return False, {"reason": "bad_timestamp", "detail": "the timestamp is not a number"}
    if age > MAX_SKEW_SECONDS:
        return False, {"reason": "stale", "detail": "the request is %d seconds old" % age}
    expected = sign(method, path, stamp, nonce, body, key=key)
    if not hmac.compare_digest(expected, str(given)):
        return False, {"reason": "bad_signature", "detail": "the signature does not match"}
    if seen_nonce is not None and seen_nonce(nonce):
        return False, {"reason": "replayed", "detail": "this nonce was already used"}
    return True, {"reason": "ok", "worker_id": lowered.get(WORKER_HEADER.lower()) or ""}
