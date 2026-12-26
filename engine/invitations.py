# -*- coding: utf-8 -*-
"""An invitation: a single-use link the owner sends from /admin, which makes a caller.

The invitation is its own object, not a request. It exists before anyone has asked for
anything, it is bound to one address, and it outlives nothing: the moment it is redeemed
it is spent. Redemption creates an access request from it and approves that request, so
the caller it produces is the same shape as one approved by hand, with the invitation
recorded as its origin.

What is stored is a digest, never the token: the plaintext exists in one place only, the
link inside the email. That has a consequence worth stating: a resend cannot repeat the
old link, because the old link cannot be reconstructed. A resend rotates the token, and
the previous link stops working. That is the honest behaviour of "hashed at rest" rather
than a limitation to hide.

Refusals are sentences, and each of the four is different, because a person holding a
dead link needs to know which kind of dead it is: unknown, expired, revoked, redeemed.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import time
from typing import Any, Dict, Optional

from engine.access import (
    INVITE_FAILED,
    INVITE_PENDING,
    INVITE_REDEEMED,
    INVITE_REVOKED,
    INVITE_SENT,
    AccessError,
    new_id,
)

MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August",
          "September", "October", "November", "December"]

#: 32 bytes of entropy, which is what the token is: base64url, 43 characters.
TOKEN_BYTES = 32

#: How long a link lives. Seven days is long enough to survive a weekend and a spam
#: filter, and short enough that a link forwarded twice is not a standing key.
EXPIRY_DAYS = 7

#: The shortest "why this person" line that is a reason rather than a keystroke.
MIN_REASON = 8
MAX_REASON = 200

#: Redemption attempts allowed per address per minute. A token with 32 bytes of entropy
#: cannot be guessed, so this is not the defence against guessing; it is the defence
#: against a script turning the page into a load test, and it is low enough that a person
#: who mistypes twice is not locked out.
REDEEM_PER_MINUTE = 5

#: The states a link can be in that are not live. Each has its own sentence.
REFUSALS = {
    "unknown": "That link is not an invitation. Check the whole address: a link broken "
               "across two lines will not open.",
    "expired": "That invitation has expired. Ask for a new one: an expired link cannot be "
               "renewed from this page.",
    "revoked": "That invitation was withdrawn before it was used, so the link is dead. Ask "
               "for a new one.",
    "redeemed": "That invitation has already been used. If you need another key, ask for a "
                "new invitation: this link cannot be redeemed twice.",
    "unconfigured": "Invitations are not configured on this deployment.",
}


def human_date(value: str) -> str:
    """An ISO moment as a person reads it: "2 January 2027". Anything else is returned."""
    try:
        moment = time.strptime(str(value or ""), "%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, TypeError):
        return str(value or "")
    return "%d %s %d" % (moment.tm_mday, MONTHS[moment.tm_mon - 1], moment.tm_year)


def token_digest(token: str) -> str:
    """The digest of a token, which is the only form that is ever stored."""
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


def _now() -> float:
    return time.time()


def _iso(moment: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(moment))


def state_of(invitation: Dict[str, Any], now: Optional[float] = None) -> str:
    """The state a reader should see: the stored one, unless the clock has moved it on."""
    status = str(invitation.get("status") or INVITE_PENDING)
    if status in (INVITE_REDEEMED, INVITE_REVOKED):
        return status
    expires_at = invitation.get("expires_at") or ""
    try:
        deadline = time.mktime(time.strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
    except (ValueError, TypeError):
        return status
    if (_now() if now is None else now) >= deadline:
        return "expired"
    return status


def build(address: str, name: Optional[str] = None, reason: Optional[str] = None,
          issuer: str = "admin", days: int = EXPIRY_DAYS) -> Dict[str, Any]:
    """The invitation record and its token, built but not stored.

    Kept apart from mint so a resend can build a replacement and hand it to the store in
    the same write that retires the old one.
    """
    """Create an invitation and return it with its token, once.

    The token is returned to the caller and stored only as a digest: nothing here keeps
    the plaintext, so it cannot leak from the store and cannot be re-sent.

    The reason is part of the record and not a nicety: an invitation is unsolicited mail
    the owner chose to send, so who invited whom and why is written down beside the link
    and carried in the email, where the recipient reads it.
    """
    clean_reason = " ".join(str(reason or "").split())
    if len(clean_reason) < MIN_REASON:
        raise AccessError(
            "An invitation needs a line saying why this person is being invited. Nothing "
            "was sent.", http_status=400, reason="reason_required")
    moment = _now()
    token = secrets.token_urlsafe(TOKEN_BYTES)
    record = {
        "id": new_id("inv_"),
        "email": str(address or "").strip(),
        "name": (str(name or "").strip() or None),
        "digest": token_digest(token),
        "status": INVITE_PENDING,
        "created_at": _iso(moment),
        "expires_at": _iso(moment + days * 86400),
        "issued_by": issuer,
        "invited_by": str(issuer or "admin"),
        "invited_at": _iso(moment),
        "reason": clean_reason[:MAX_REASON],
        "sent_at": None,
        "redeemed_at": None,
        "caller_id": None,
        "revoked_at": None,
        "attempts": 0,
        "last_error": None,
        "note": None,
    }
    return {"invitation": record, "token": token}


def mint(store, address: str, name: Optional[str] = None, reason: Optional[str] = None,
         issuer: str = "admin", days: int = EXPIRY_DAYS) -> Dict[str, Any]:
    """Build an invitation and store it, with its send counted, in one write."""
    built = build(address, name=name, reason=reason, issuer=issuer, days=days)
    # One write: the caps and the suppression list are decided against the same document
    # this record is written into, so two requests cannot both pass on one allowance.
    store.create_invitation(built["invitation"], kind="mint")
    return built


def find(store, token: str) -> Optional[Dict[str, Any]]:
    """The invitation this token belongs to, or None. The comparison is constant time."""
    if not token:
        return None
    return store.invitation_by_digest(token_digest(token))


#: Where the unsubscribe link is signed from. The deployment's own admin secret, with a
#: domain separator, so this needs no new variable and cannot be forged by anyone who has
#: not got that secret. Rotating it retires every unsubscribe link already sent, which is
#: the honest cost of deriving it rather than storing a second secret.
UNSUBSCRIBE_SECRET_ENV = "ARSENAL_ADMIN_SECRET"
UNSUBSCRIBE_SALT = b"arsenal-unsubscribe:"


def _unsubscribe_key(env: Optional[Dict[str, str]] = None) -> Optional[bytes]:
    secret = ((env or os.environ).get(UNSUBSCRIBE_SECRET_ENV) or "").strip()
    if not secret:
        return None
    return hashlib.sha256(UNSUBSCRIBE_SALT + secret.encode("utf-8")).digest()


def unsubscribe_token(address: Any, env: Optional[Dict[str, str]] = None) -> Optional[str]:
    """A signed token naming one address, or None when there is no secret to sign with."""
    key = _unsubscribe_key(env)
    if key is None:
        return None
    wanted = str(address or "").strip().lower()
    if not wanted:
        return None
    signature = hmac.new(key, wanted.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    encoded = base64.urlsafe_b64encode(wanted.encode("utf-8")).decode("ascii").rstrip("=")
    return encoded + "." + signature


def unsubscribe_address(token: str, env: Optional[Dict[str, str]] = None) -> Optional[str]:
    """The address a token names, or None when it is not one this deployment signed."""
    key = _unsubscribe_key(env)
    if key is None or not token or "." not in str(token):
        return None
    encoded, _, signature = str(token).rpartition(".")
    try:
        address = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4)).decode("utf-8")
    except (ValueError, UnicodeDecodeError):
        return None
    expected = hmac.new(key, address.encode("utf-8"), hashlib.sha256).hexdigest()[:32]
    if not hmac.compare_digest(expected, signature):
        return None
    return address


def unsubscribe_link(address: Any, env: Optional[Dict[str, str]] = None) -> Optional[str]:
    token = unsubscribe_token(address, env)
    if token is None:
        return None
    base = ((env or os.environ).get("ARSENAL_PUBLIC_URL") or "").strip().rstrip("/")
    return (base + "/unsubscribe/" + token) if base else ("/unsubscribe/" + token)


def link_for(token: str, env: Optional[Dict[str, str]] = None) -> str:
    """The URL a person opens. It is built from the deployment's own base, not guessed."""
    base = ((env or os.environ).get("ARSENAL_PUBLIC_URL") or "").strip().rstrip("/")
    return (base + "/invite/" + token) if base else ("/invite/" + token)


def mark_sent(store, invitation_id: str) -> Dict[str, Any]:
    return store.update_invitation(invitation_id, status=INVITE_SENT, sent_at=_iso(_now()),
                                   last_error=None)


def mark_failed(store, invitation_id: str, sentence: str) -> Dict[str, Any]:
    current = store.invitation(invitation_id)
    return store.update_invitation(
        invitation_id, status=INVITE_FAILED, last_error=str(sentence)[:400],
        attempts=int(current.get("attempts") or 0) + 1)


def revoke(store, invitation_id: str) -> Dict[str, Any]:
    """Withdraw an unused invitation. A redeemed one cannot be revoked: it is spent."""
    invitation = store.invitation(invitation_id)
    state = state_of(invitation)
    if state == INVITE_REDEEMED:
        raise AccessError("That invitation was already redeemed; revoking it would not "
                          "take back the key it produced. Revoke the caller instead.",
                          http_status=409, reason="invitation_redeemed")
    if state == INVITE_REVOKED:
        return invitation
    return store.update_invitation(invitation_id, status=INVITE_REVOKED,
                                   revoked_at=_iso(_now()))


def redeem(store, token: str) -> Dict[str, Any]:
    """Spend one invitation and return the key once.

    The find is a read; everything that changes is one call into the store, so the claim,
    the request, the caller and the key are one write. Single use is that write's
    transition, not a check followed by an act.
    """
    invitation = find(store, token)
    if invitation is None:
        raise AccessError(REFUSALS["unknown"], http_status=404, reason="invitation_unknown")
    state = state_of(invitation)
    if state == "expired":
        raise AccessError(REFUSALS["expired"], http_status=410, reason="invitation_expired")
    if state == INVITE_REVOKED:
        raise AccessError(REFUSALS["revoked"], http_status=410, reason="invitation_revoked")
    if state == INVITE_REDEEMED:
        raise AccessError(REFUSALS["redeemed"], http_status=409, reason="invitation_redeemed")
    return store.redeem_invitation(invitation["id"])
