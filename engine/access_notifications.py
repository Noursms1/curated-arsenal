# -*- coding: utf-8 -*-
"""Email for a new access request: stored first, announced after, never in the way.

The admin page is where an access request lands, and until now it landed silently:
`POST /api/access/request` recorded the request and told nobody. This module is the
announcement, and it is deliberately *not* the pilot's Telegram path. That path's
own header states the transport is Telegram and only Telegram, with no fallback and
no default destination, and that its message excludes the requester's email address
because Telegram sits outside the product boundary. None of that transfers here:

* the destination is the owner's own inbox, so the message may carry the address;
* the transport is an HTTP API, not a bot, because a serverless function that
  returns before an SMTP exchange completes drops the message silently (Vercel's own
  guidance: SMTP is the harder path, the HTTP API is the reliable one);
* the destination is a stored setting or a deployment variable, and with neither set
  the send fails closed: no address is written into the code, so a client's request
  cannot be mailed to whoever happened to be in the source.

What is shared is the vocabulary and the discipline, not the code: the same
pending / sent / failed states, the credential read where it is used, a sentence
rather than an exception class in `last_error`, and a failed send that leaves the
request stored and retryable.

The message's contents are a decision, not an accident. It carries the name, the
address, the arrival time, the request id and the /admin link. It does not carry the
free-text use case the visitor typed, because that text can hold anything including
something pasted by mistake, and an email is a second copy outside the product's
boundary; it does not carry the address hash, which is internal; and it never
carries a credential. If the destination were ever wrong, what leaks is a name, an
address, a time and a link to a page that needs the admin secret to open.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from typing import Any, Callable, Dict, Optional

#: Where the destination is kept: the access state's own settings map, the same way
#: the pilot path keeps its chat id. A setting saved from the page, not a constant.
ACCESS_NOTIFICATION_SETTING = "access_notification_email"

#: A destination put in the deployment's configuration wins over one saved on the page,
#: the way the pilot path resolves its chat id: a value someone deliberately set in
#: Vercel is not overridden by a value a page saved.
DESTINATION_ENV = "ARSENAL_ACCESS_NOTIFY_EMAIL"

#: The sending credential. Read where it is used, never stored, never logged, never
#: echoed in a response. Absent means a clean "not configured" state, not a crash.
API_KEY_ENV = "RESEND_API_KEY"

#: The other way out: the owner's own mailbox over SMTP, which needs no domain. Four
#: names, chosen with the owner so that creating them is one round trip and no rename
#: later. The password is an app password, not the account password: Google refuses the
#: account password over SMTP once two-step verification is on, which it is.
SMTP_HOST_ENV = "SMTP_HOST"
SMTP_PORT_ENV = "SMTP_PORT"
SMTP_USER_ENV = "SMTP_USER"
SMTP_PASS_ENV = "SMTP_PASS"
#: What a recipient sees instead of a bare address. A phrase with a space and no comma
#: or angle bracket, so it needs no quoting and no RFC 2047 encoding; the address beside
#: it is the account, which is what Gmail insists on for a From it will not rewrite.
SENDER_NAME = "Curated Arsenal"
SMTP_HOST_DEFAULT = "smtp.gmail.com"
SMTP_PORT_DEFAULT = 587

#: A send happens inside a request with a 60 second ceiling, so it is given fifteen and
#: fails into the record's state rather than holding the response open until the ceiling.
SMTP_TIMEOUT_SECONDS = 15

#: What a refused app password means, said once, because the failure looks like a bug
#: and is not one: an app password dies when the account's own password changes.
SMTP_CAVEAT = (
    "If a send ever comes back with 535, the Google account's password changed and "
    "Google revoked its app passwords: create a new one and replace " + SMTP_PASS_ENV + ".")

SMTP_AUTH_SENTENCE = (
    "Gmail refused the app password (535). If the Google account's password changed, "
    "Google revoked its app passwords: create a new one and replace " + SMTP_PASS_ENV + ".")

#: Who the mail comes from, and where it is posted. The sender is a seam: Resend's
#: shared testing domain reaches the account's own address without a verified domain,
#: and a verified domain later is a change to this value and nothing else.
SENDER_ENV = "ARSENAL_ACCESS_NOTIFY_FROM"
SENDER_DEFAULT = "onboarding@resend.dev"
ENDPOINT_ENV = "ARSENAL_ACCESS_NOTIFY_ENDPOINT"
ENDPOINT_DEFAULT = "https://api.resend.com/emails"

#: The link the announcement points at. The same variable the pilot announcement uses,
#: because it is the same page; a second name for one fact is how the two drift apart.
ADMIN_URL_ENV = "ARSENAL_PILOT_ADMIN_URL"
PUBLIC_URL_ENV = "ARSENAL_PUBLIC_URL"

#: The postal address that has to appear in an invitation. A work address or a PO box,
#: never a home address: it is published in every invitation that leaves. It is a setting
#: on the page and an environment variable, and its absence closes sending rather than
#: being quietly omitted, because a footer nobody notices is a footer nobody checks.
POSTAL_ADDRESS_ENV = "ARSENAL_POSTAL_ADDRESS"
POSTAL_ADDRESS_SETTING = "access_notification_postal_address"

NOTIFY_PENDING = "pending"
NOTIFY_SENT = "sent"
NOTIFY_FAILED = "failed"
NOTIFY_STATES = (NOTIFY_PENDING, NOTIFY_SENT, NOTIFY_FAILED)

#: What the provider's own refusals mean, in words a person can act on at the moment
#: they need to. The status code alone tells the owner nothing.
REFUSALS = {
    401: "Resend rejected the API key (401). " + API_KEY_ENV + " is wrong or was revoked; "
         "create another key in the Resend dashboard and set it in Vercel.",
    403: "Resend refused (403): the shared testing sender can only reach the address the "
         "Resend account itself was created with. Sign the account up with the destination "
         "address, or verify a domain and set " + SENDER_ENV + " to an address on it.",
    422: "Resend rejected the message as invalid (422). Check the destination address and "
         "the sender: " + SENDER_ENV + " must be an address Resend is allowed to send from.",
    429: "Resend is rate limiting or the plan's quota is spent (429). Nothing is lost: "
         "the request is stored, and the announcement can be retried from /admin.",
}


def _env(env: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    return os.environ if env is None else env


def api_key(env: Optional[Dict[str, str]] = None) -> Optional[str]:
    """Read where it is used, never stored, never logged, never echoed."""
    return (_env(env).get(API_KEY_ENV) or "").strip() or None


def formatted_from(address: str, name: Optional[str] = None) -> str:
    """`Curated Arsenal <address>`, built with the header machinery rather than by hand.

    email.headerregistry quotes a display name that needs it and leaves one that does not
    alone, which is why the common case comes out exactly as written.
    """
    from email.headerregistry import Address

    return str(Address(display_name=name or SENDER_NAME, addr_spec=str(address or "").strip()))


def sender(env: Optional[Dict[str, str]] = None) -> str:
    return ((_env(env).get(SENDER_ENV) or "").strip() or SENDER_DEFAULT)


def endpoint(env: Optional[Dict[str, str]] = None) -> str:
    return ((_env(env).get(ENDPOINT_ENV) or "").strip().rstrip("/") or ENDPOINT_DEFAULT)


def smtp_settings(env: Optional[Dict[str, str]] = None) -> Optional[Dict[str, Any]]:
    """The SMTP configuration, or None when it is not configured.

    User and password are the two that must be present; host and port default to Gmail,
    so the common case is two variables. The password is stripped of whitespace because
    Google displays an app password in four groups of four and people paste it that way.
    """
    values = _env(env)
    user = (values.get(SMTP_USER_ENV) or "").strip()
    password = "".join((values.get(SMTP_PASS_ENV) or "").split())
    if not user or not password:
        return None
    host = (values.get(SMTP_HOST_ENV) or "").strip() or SMTP_HOST_DEFAULT
    raw_port = (values.get(SMTP_PORT_ENV) or "").strip()
    try:
        port = int(raw_port) if raw_port else SMTP_PORT_DEFAULT
    except ValueError:
        port = SMTP_PORT_DEFAULT
    return {"host": host, "port": port, "user": user, "password": password,
            "implicit_tls": port == 465}


def transport_name(env: Optional[Dict[str, str]] = None) -> str:
    """Which transport this deployment would use. One choice, made by what is set."""
    if smtp_settings(env) is not None:
        return "smtp"
    if api_key(env) is not None:
        return "resend"
    return "none"


def credential_sentence(env: Optional[Dict[str, str]] = None) -> str:
    """What to set, naming the transport that was chosen and the one that is missing."""
    values = _env(env)
    has_user = bool((values.get(SMTP_USER_ENV) or "").strip())
    has_password = bool((values.get(SMTP_PASS_ENV) or "").strip())
    if has_user != has_password:
        missing = SMTP_PASS_ENV if has_user else SMTP_USER_ENV
        return ("the sending credential is incomplete: " + missing + " is not set, so "
                "nothing was sent.")
    return ("no sending credential is configured: set " + SMTP_USER_ENV + " and "
            + SMTP_PASS_ENV + " (an app password) to send over SMTP, or " + API_KEY_ENV
            + " to send through Resend.")


def postal_address(env: Optional[Dict[str, str]] = None, store=None) -> Optional[str]:
    """The postal address an invitation carries, from the deployment or from the page."""
    from_env = (_env(env).get(POSTAL_ADDRESS_ENV) or "").strip()
    if from_env:
        return from_env
    getter = getattr(store, "setting", None) if store is not None else None
    if getter is None:
        return None
    try:
        return (getter(POSTAL_ADDRESS_SETTING) or "").strip() or None
    except Exception:  # noqa: BLE001 - an unreadable setting is an absent one
        return None


def admin_url(env: Optional[Dict[str, str]] = None) -> Optional[str]:
    return (_env(env).get(ADMIN_URL_ENV) or "").strip() or None


def looks_like_an_address(value: Any) -> bool:
    """One @, something on each side, no whitespace, no control characters.

    Deliberately not an RFC 5322 parser: the point is to refuse a typo and a header
    injection, not to accept every address the standard allows.
    """
    text = str(value or "").strip()
    if not text or len(text) > 254 or text.count("@") != 1:
        return False
    if any(character.isspace() or ord(character) < 32 for character in text):
        return False
    local, _, domain = text.partition("@")
    return bool(local) and "." in domain and not domain.startswith(".") and not domain.endswith(".")


def stored_destination(store) -> Optional[str]:
    """The address the page saved, if the store keeps one."""
    getter = getattr(store, "setting", None)
    if getter is None:
        return None
    try:
        return (getter(ACCESS_NOTIFICATION_SETTING) or "").strip() or None
    except Exception:  # noqa: BLE001 - an unreadable setting is an absent one
        return None


def destination_sentence(env: Optional[Dict[str, str]] = None) -> str:
    """What to set when there is no destination, said the way the credential one is.

    There is no default address, deliberately: a destination is the owner's decision,
    and an address written into the code would send a client's request to whoever
    that address belongs to when a variable goes missing.
    """
    return ("no destination is configured: set " + DESTINATION_ENV + " or save one on "
            "the /admin page, so nothing was sent.")


def resolve_destination(env: Optional[Dict[str, str]] = None, store=None) -> Dict[str, Any]:
    """Which address an announcement would use, and where that value came from.

    Two sources and no third: a variable set in the deployment, or an address saved
    on the page. With neither, the address is None and `announce` refuses rather than
    sending somewhere the repository chose.
    """
    from_env = (_env(env).get(DESTINATION_ENV) or "").strip() or None
    from_store = stored_destination(store) if store is not None else None
    if from_env:
        return {"address": from_env, "source": "environment", "stored": from_store,
                "conflict": bool(from_store and from_store != from_env)}
    if from_store:
        return {"address": from_store, "source": "stored", "stored": from_store,
                "conflict": False}
    return {"address": None, "source": "unset", "stored": None,
            "conflict": False}


def _one_line(value: Any) -> str:
    """A value fit for a header: the first line, with control characters removed.

    Cutting at the first line break rather than joining the lines is the difference
    between "Ada" and "Ada Bcc: someone@example.test" in a subject: the second is not
    a header injection, but it is a line the sender did not write, and a name is not a
    place to accept one.
    """
    text = str(value or "")
    for separator in ("\r", "\n"):
        text = text.split(separator)[0]
    return "".join(character for character in text if ord(character) >= 32).strip()


#: The request kinds whose submission carries the requester's address. One event shape
#: for all of them, because "a request arrived" is one fact however it arrived; the
#: transports render it differently and that difference is deliberate, not drift.
ACCESS_REQUEST = "access_request"
PILOT_REQUEST = "pilot_request"
INVITATION = "invitation"
KIND_TITLES = {
    ACCESS_REQUEST: "access request",
    PILOT_REQUEST: "proof-pack request",
    INVITATION: "invitation",
}


def event_for(kind: str, *, request_id: Any, name: Any = None, email: Any = None,
              arrived_at: Any = None, audience: Any = None) -> Dict[str, Any]:
    """The one record of "a request arrived", which every transport reads.

    It carries the address because the email's destination is the owner's own inbox;
    what a given transport *renders* is that transport's decision - the Telegram
    message still excludes the address, which is its documented invariant.
    """
    return {"kind": kind, "id": request_id, "name": name, "email": email,
            "arrived_at": arrived_at, "audience": audience}


def message_for(event: Dict[str, Any], admin_url_value: Optional[str]) -> Dict[str, str]:
    """The subject and the plain-text body for one event, and nothing else.

    An invitation is the one event whose reader is not the owner, so it has its own body:
    the link, and what the link does. It never carries the owner's /admin address, which
    the other kinds append, because that address is the owner's door and not the
    invitee's.
    """
    if event.get("kind") == INVITATION:
        return _invitation_message(event)
    title = KIND_TITLES.get(event.get("kind"), "request")
    name = _one_line(event.get("name")) or "(no name given)"
    address = _one_line(event.get("email"))
    arrived = _one_line(event.get("arrived_at"))
    request_id = _one_line(event.get("id"))

    subject = "New " + title + ": " + name
    lines = [
        "A new " + title + " arrived on the admin page.",
        "",
        "Name: " + name,
        "Email: " + (address or "(none given)"),
        "Arrived: " + (arrived or "(unknown)"),
        "Request: " + request_id,
    ]
    if event.get("audience"):
        lines.append("Asking as: " + _one_line(event["audience"]))
    if event.get("link"):
        lines += ["", "Open it: " + str(event["link"])]
        lines.append("The link works once and expires; it is not a key, and it carries none.")
    if admin_url_value:
        lines += ["", "Open /admin: " + admin_url_value]
    lines += [
        "",
        "Nothing has been issued. Decide it on the admin page; this message is only "
        "the announcement.",
    ]
    return {"subject": subject, "text": "\n".join(lines)}


def _invitation_message(event: Dict[str, Any]) -> Dict[str, str]:
    """What the invited person reads: their link, and the two facts about it."""
    name = _one_line(event.get("name")) or "there"
    link = _one_line(event.get("link"))
    expires = _one_line(event.get("expires_at"))
    reason = _one_line(event.get("reason"))
    unsubscribe = _one_line(event.get("unsubscribe"))
    postal = _one_line(event.get("postal_address"))
    lines = [
        "Hello " + name + ",",
        "",
        "You have been invited to Curated Arsenal. This link is yours alone and it works "
        "once: opening it asks for one press of a button, and then shows a key.",
        "",
        "Open it: " + link,
        "",
    ]
    if expires:
        lines.append("It expires " + expires + ".")
    if reason:
        lines += ["", "Why you are getting this: " + reason]
    lines += [
        "The link is not a key and carries none. If you were not expecting this, ignore it "
        "and nothing happens.",
    ]
    if unsubscribe:
        lines += ["", "Do not invite me again: " + unsubscribe]
    if postal:
        lines += ["", postal]
    return {"subject": "Your invitation to Curated Arsenal", "text": "\n".join(lines)}


def _post_json(url: str, payload: Dict[str, Any], key: str) -> None:
    """One POST, five seconds, and a non-2xx is a failure with a sentence attached."""
    request = urllib.request.Request(url, data=json.dumps(payload).encode("utf-8"), method="POST")
    request.add_header("Content-Type", "application/json")
    request.add_header("Authorization", "Bearer " + key)
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            if response.status >= 400:
                raise RuntimeError("the destination answered %d" % response.status)
    except urllib.error.HTTPError as error:
        raise RuntimeError(REFUSALS.get(
            error.code, "Resend answered %d and the message was not delivered." % error.code))
    except Exception as error:  # noqa: BLE001 - a class name is not a sentence
        raise RuntimeError("the message could not be sent (%s)." % error.__class__.__name__)


def smtp_notifier(settings: Dict[str, Any]) -> Callable[[Dict[str, str], str], None]:
    """A transport that sends through the owner's own mailbox.

    The From and the Reply-To are the authenticated account: Gmail rewrites a From that
    is not the account (or an address it is not allowed to send as), and a message whose
    From is rewritten looks like a forgery to a careful reader. Sending as the account
    itself is the shape that survives that.
    """
    def send(message: Dict[str, str], destination: str) -> None:
        _smtp_send(settings, message, destination)

    return send


def _smtp_send(settings: Dict[str, Any], message: Dict[str, str], destination: str) -> None:
    """One send, awaited, with a ceiling, and a sentence instead of an exception class."""
    import smtplib
    from email.message import EmailMessage

    letter = EmailMessage()
    # smtplib takes the envelope sender from the address inside this header, so the
    # display name changes what the recipient reads and not who the mail is from.
    letter["From"] = formatted_from(settings["user"])
    letter["To"] = destination
    letter["Reply-To"] = formatted_from(settings["user"])
    letter["Subject"] = message.get("subject") or ""
    letter.set_content(message.get("text") or "")
    try:
        if settings["implicit_tls"]:
            connection = smtplib.SMTP_SSL(settings["host"], settings["port"],
                                          timeout=SMTP_TIMEOUT_SECONDS)
        else:
            connection = smtplib.SMTP(settings["host"], settings["port"],
                                      timeout=SMTP_TIMEOUT_SECONDS)
        with connection as server:
            if not settings["implicit_tls"]:
                server.starttls()
            server.login(settings["user"], settings["password"])
            server.send_message(letter)
    except smtplib.SMTPAuthenticationError as error:
        raise RuntimeError(SMTP_AUTH_SENTENCE) from error
    except smtplib.SMTPRecipientsRefused as error:
        raise RuntimeError("Gmail refused the recipient %s, so nothing was delivered."
                           % destination) from error
    except (TimeoutError, OSError) as error:
        raise RuntimeError("the SMTP connection failed (%s) after %d seconds."
                           % (error.__class__.__name__, SMTP_TIMEOUT_SECONDS)) from error
    except smtplib.SMTPException as error:
        raise RuntimeError("Gmail answered and the message was not sent (%s)."
                           % error.__class__.__name__) from error


def notifier_from_env(env: Optional[Dict[str, str]] = None):
    """The HTTP transport, or None when no credential is configured.

    None is the correct answer, not an error: the caller records a failed state whose
    sentence names the variable, which is what /admin shows until somebody sets it.
    """
    settings = smtp_settings(env)
    if settings is not None:
        return smtp_notifier(settings)
    key = api_key(env)
    if not key:
        return None
    url = endpoint(env)
    from_address = sender(env)

    def send(message: Dict[str, str], destination: str) -> None:
        _post_json(url, {"from": formatted_from(from_address), "to": [destination],
                         "subject": message["subject"], "text": message["text"]}, key)

    return send


def announce(event: Dict[str, Any], notifier=None, env: Optional[Dict[str, str]] = None,
             store=None, previous: Optional[Dict[str, Any]] = None,
             destination: Optional[str] = None) -> Dict[str, Any]:
    """Render one event, send it, and return the state.

    It persists nothing: the caller owns its own record, so the access request keeps
    its state on the access record and a pilot case keeps its own on the case. What is
    shared is the event, the destination and the state machine - not a second store.

    `destination` overrides the owner's stored address for the one kind of message that
    is addressed to somebody else: an invitation goes to the person invited, and the
    owner's /admin address stays out of it.
    """
    resolved = resolve_destination(env, store)
    outward = str(destination or "").strip()
    destination = outward or resolved["address"]
    send = notifier if notifier is not None else notifier_from_env(env)
    # The attempt count is the record's history, not this call's: a retry that said
    # "1" every time would hide how many times it has been tried.
    earlier = dict(previous or {})
    state: Dict[str, Any] = {"attempts": int(earlier.get("attempts") or 0),
                             "destination": destination,
                             "destination_source": ("invitation" if outward else resolved["source"]),
                             "transport": transport_name(env),
                             "notifier": ("injected" if notifier is not None else "configured"),
                             "kind": event.get("kind")}

    if send is None:
        state.update({"state": NOTIFY_FAILED, "last_error": credential_sentence(env)})
    elif not destination:
        # No variable and nothing saved. Refused here, before the address is looked at,
        # so the row says what to set instead of naming a destination that does not
        # exist - the same shape a missing credential takes.
        state.update({"state": NOTIFY_FAILED, "last_error": destination_sentence(env)})
    elif not looks_like_an_address(destination):
        state.update({"state": NOTIFY_FAILED,
                      "last_error": "the destination is not an email address: " + destination})
    elif outward and not str(event.get("link") or "").strip():
        state.update({"state": NOTIFY_FAILED,
                      "last_error": "the invitation link is not configured: set " + PUBLIC_URL_ENV})
    elif outward and not str(event.get("reason") or "").strip():
        state.update({"state": NOTIFY_FAILED,
                      "last_error": "the invitation has no reason line, and an invitation "
                                    "without one is not sent."})
    elif outward and not str(event.get("postal_address") or "").strip():
        state.update({"state": NOTIFY_FAILED,
                      "last_error": "the postal address an invitation must carry is not set: "
                                    "set " + POSTAL_ADDRESS_ENV + " or save one on the page."})
    elif outward and not str(event.get("unsubscribe") or "").strip():
        state.update({"state": NOTIFY_FAILED,
                      "last_error": "the unsubscribe link is not configured: set "
                                    "ARSENAL_ADMIN_SECRET and ARSENAL_PUBLIC_URL."})
    elif not outward and not admin_url(env):
        state.update({"state": NOTIFY_FAILED,
                      "last_error": "the /admin link is not configured: set " + ADMIN_URL_ENV})
    else:
        try:
            send(message_for(event, None if outward else admin_url(env)), destination)
        except Exception as exc:  # noqa: BLE001 - the sentence is the payload
            state.update({"state": NOTIFY_FAILED, "last_error": str(exc) or exc.__class__.__name__})
            state["attempts"] = int(state.get("attempts") or 0) + 1
        else:
            state.update({"state": NOTIFY_SENT, "last_error": None,
                          "sent_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())})
            state["attempts"] = int(state.get("attempts") or 0) + 1
    return state


def notify(store, record: Dict[str, Any], notifier=None,
           env: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
    """Announce one stored access request, and keep the state on the request."""
    event = event_for(ACCESS_REQUEST, request_id=record.get("id"), name=record.get("name"),
                      email=record.get("email"), arrived_at=record.get("created_at"))
    state = announce(event, notifier=notifier, env=env, store=store,
                     previous=record.get("notification"))
    record["notification"] = state
    recorder = getattr(store, "record_notification", None)
    if recorder is not None:
        try:
            recorder(record.get("id"), state)
        except Exception:  # noqa: BLE001 - a store that cannot keep the state keeps the request
            pass
    return state


def notify_pilot(book, record: Dict[str, Any], notifier=None,
                 env: Optional[Dict[str, str]] = None,
                 settings_store=None) -> Dict[str, Any]:
    """Announce one stored pilot case by email, and keep the state on the case.

    The Telegram announcement for the same case is `engine.pilot.notify`, called from
    the same place: one trigger, two destinations. This one renders the address, which
    the Telegram message deliberately does not.
    """
    requester = record.get("requester") or {}
    event = event_for(PILOT_REQUEST, request_id=record.get("case_id"),
                      name=requester.get("name") or requester.get("display_name"),
                      email=requester.get("email"),
                      arrived_at=record.get("submitted_at"),
                      audience=record.get("audience_label"))
    state = announce(event, notifier=notifier, env=env,
                     store=settings_store if settings_store is not None else book,
                     previous=record.get("email_notification"))
    record["email_notification"] = state
    updater = getattr(book, "update", None)
    if updater is not None:
        try:
            updater(record)
        except Exception:  # noqa: BLE001 - the case is already stored
            pass
    return state


