# -*- coding: utf-8 -*-
"""An out-of-band callback host, so a blind finding can be proven.

A blind injection gives nothing back in the response: the proof arrives
somewhere else, minutes later, from a server we do not control. This module
holds the somewhere else. It registers with an interactsh server, keeps the
keypair that decrypts what comes back, hands a callback host to whatever needs
one, and reads the interactions afterwards.

One setting moves it. ``ARSENAL_OAST_DOMAIN`` names the domain callbacks should
use; when it is set nothing is registered and no keypair is needed, because the
domain is ours and the server behind it already answers for it. Until then the
module registers with a public interactsh server, which is enough to prove a
callback today.

What a tool receives is one host, in ``ARSENAL_OAST_HOST``, and one URL in
``ARSENAL_OAST_URL``. A host is ``<33 characters>.<domain>``: the first 20
characters are the correlation id the server attributes interactions to, the
last 13 are unique to that host. That shape is the protocol's, not ours: the
server finds the id by sliding a 33-character window over each label of the host
it was asked for, so a shorter label is never attributed to anything.

The private key never leaves this module. It is sealed with the same key the
test-account sessions use when one is configured, and it is never put in a
report, a finding or a tool's environment.
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import string
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional

from engine import access

# A public interactsh server, and the one setting that replaces it.
DEFAULT_SERVER = "https://oast.pro"
SERVER_ENV = "ARSENAL_OAST_SERVER"
DOMAIN_ENV = "ARSENAL_OAST_DOMAIN"
# What a tool reads. Both are handed to every tool subprocess.
TOOL_HOST_ENV = "ARSENAL_OAST_HOST"
TOOL_URL_ENV = "ARSENAL_OAST_URL"

# The protocol's lengths: a 20-character correlation id, a 33-character label.
ID_LENGTH = 20
UNIQUE_LENGTH = 13
LABEL_LENGTH = ID_LENGTH + UNIQUE_LENGTH

REQUEST_TIMEOUT = 20
POLL_ATTEMPTS = 6
POLL_DELAY = 3.0

STATE_SUFFIX = ".oast.json"

# One store read per process per few minutes: a tool run must not wait on the
# state store, and the registration changes about never.
SESSION_CACHE_SECONDS = 300.0
_SESSION_CACHE: Dict[str, Any] = {"session": None, "at": 0.0}

_ALPHABET = string.ascii_lowercase + string.digits


class OastError(RuntimeError):
    """The callback service could not be used."""


def _token(length: int) -> str:
    return "".join(secrets.choice(_ALPHABET) for _ in range(length))


def server_url(env: Optional[Dict[str, str]] = None) -> str:
    source = os.environ if env is None else env
    configured = str(source.get(SERVER_ENV) or "").strip().rstrip("/")
    return configured or DEFAULT_SERVER


def configured_domain(env: Optional[Dict[str, str]] = None) -> Optional[str]:
    """The domain we own, when the deployment has one.

    Set this and the module stops registering anywhere: the callbacks go to a
    domain that already answers for them, which is the whole difference between
    borrowing a public server and running one.
    """
    source = os.environ if env is None else env
    value = str(source.get(DOMAIN_ENV) or "").strip().strip(".").lower()
    return value or None


# ------------------------------------------------------------------ storage
def store_from_env():
    """The deployment's store, under an OAST key of its own."""
    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(base.url, base.token, "%s:oast" % base.prefix)
    return access.FileStateStore(base.path + STATE_SUFFIX)


class _Book:
    """One stored registration, kept so a host survives a restart."""

    def __init__(self, store: Any = None):
        self.store = store or store_from_env()

    def load(self) -> Optional[Dict[str, Any]]:
        try:
            doc = self.store.load_doc()
        except Exception:  # noqa: BLE001 - no store is not an error here
            return None
        if not isinstance(doc, dict):
            return None
        session = doc.get("session")
        return session if isinstance(session, dict) else None

    def save(self, session: Dict[str, Any]) -> Dict[str, Any]:
        self.store.save_doc({"session": session})
        return session

    def clear(self) -> None:
        try:
            self.store.save_doc({})
        except Exception:  # noqa: BLE001 - clearing is best effort
            pass


def _seal_private_key(pem: str) -> Dict[str, Any]:
    """Keep the private key sealed when the deployment has a sealing key.

    The same key the test-account sessions use. Without one the key is kept as
    the store keeps everything else, and the record says it is not sealed so a
    reader knows what they are looking at.
    """
    from engine import sessions

    try:
        key = sessions.key_from_env()
    except Exception:  # noqa: BLE001 - no sealing key is a supported deployment
        return {"private_key": pem, "sealed": False}
    return {"sealed_private_key": sessions.seal({"private_key": pem}, key), "sealed": True}


def _open_private_key(session: Dict[str, Any]) -> Optional[str]:
    if session.get("private_key"):
        return str(session["private_key"])
    sealed = session.get("sealed_private_key")
    if not sealed:
        return None
    from engine import sessions

    try:
        key = sessions.key_from_env()
    except Exception:  # noqa: BLE001 - a key that is gone cannot open anything
        return None
    try:
        return str(sessions.unseal(sealed, key).get("private_key") or "")
    except Exception:  # noqa: BLE001 - a key sealed elsewhere is unreadable, not fatal
        return None


# ------------------------------------------------------------------ keys
def _keypair() -> tuple:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    private_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    return base64.b64encode(public_pem).decode("ascii"), private_pem


def _private_key(pem: str):
    from cryptography.hazmat.primitives import serialization

    return serialization.load_pem_private_key(pem.encode("ascii"), password=None)


# ------------------------------------------------------------------ register
def register(server: Optional[str] = None, book: Optional[_Book] = None) -> Dict[str, Any]:
    """Register with the server and keep the session.

    The server answers "registration successful" and nothing else, so the id and
    the secret are ours: the id is what it attributes interactions to, the
    secret is what lets us read them back.
    """
    server = (server or server_url()).rstrip("/")
    public_key, private_key = _keypair()
    correlation_id = _token(ID_LENGTH)
    secret_key = _token(ID_LENGTH)
    body = json.dumps(
        {
            "public-key": public_key,
            "secret-key": secret_key,
            "correlation-id": correlation_id,
        }
    ).encode("utf-8")
    request = urllib.request.Request(
        server + "/register",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT) as response:
            raw = response.read().decode("utf-8", "replace")
            status = response.status
    except urllib.error.HTTPError as exc:
        raise OastError(
            "the callback service refused the registration: HTTP %s %s"
            % (exc.code, exc.read().decode("utf-8", "replace")[:200])
        )
    except Exception as exc:  # noqa: BLE001 - a transport failure is the whole answer
        raise OastError("the callback service could not be reached: %s" % str(exc)[:200])
    if status != 200:
        raise OastError("the callback service answered HTTP %s" % status)

    domain = server.split("//", 1)[-1].split("/", 1)[0]
    session = {
        "server": server,
        "domain": domain,
        "correlation_id": correlation_id,
        "secret_key": secret_key,
        "registered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "message": raw.strip()[:200],
    }
    session.update(_seal_private_key(private_key))
    (book or _Book()).save(session)
    if book is None:
        _SESSION_CACHE["session"] = session
        _SESSION_CACHE["at"] = time.time()
    return session


def load(book: Optional[_Book] = None) -> Optional[Dict[str, Any]]:
    """The stored session, from the process cache when it is fresh.

    The cache is what keeps a tool run from waiting on the state store: the
    registration changes when somebody registers, which is not during a run.
    """
    if book is None:
        cached = _SESSION_CACHE.get("session")
        if cached and (time.time() - float(_SESSION_CACHE.get("at") or 0)) < SESSION_CACHE_SECONDS:
            return cached
    session = (book or _Book()).load()
    if book is None:
        _SESSION_CACHE["session"] = session
        _SESSION_CACHE["at"] = time.time()
    return session


def _forget() -> None:
    _SESSION_CACHE["session"] = None
    _SESSION_CACHE["at"] = 0.0


def ensure(book: Optional[_Book] = None) -> Dict[str, Any]:
    """The session to use: the stored one, or a new registration."""
    session = load(book)
    if session and session.get("correlation_id") and session.get("domain"):
        return session
    return register(book=book)


def deregister(session: Optional[Dict[str, Any]] = None, book: Optional[_Book] = None) -> bool:
    """Give the id back, so the server stops keeping our interactions."""
    session = session or load(book)
    if not session:
        return False
    body = json.dumps(
        {"correlation-id": session.get("correlation_id"), "secret-key": session.get("secret_key")}
    ).encode("utf-8")
    request = urllib.request.Request(
        str(session.get("server")).rstrip("/") + "/deregister",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=REQUEST_TIMEOUT):
            pass
    except Exception:  # noqa: BLE001 - a failed deregistration changes nothing for us
        return False
    (book or _Book()).clear()
    _forget()
    return True


# ------------------------------------------------------------------ the host
def callback_host(session: Optional[Dict[str, Any]] = None) -> Optional[str]:
    """One host to hand out, or None when there is no domain to hand out.

    A configured domain wins and needs no registration. Otherwise the stored
    session's domain is used. The label is the protocol's: 20 characters of
    correlation id, then 13 that are unique to this host.
    """
    domain = configured_domain()
    if domain:
        session = session or load()
        prefix = str((session or {}).get("correlation_id") or _token(ID_LENGTH))
        return "%s%s.%s" % (prefix[:ID_LENGTH], _token(UNIQUE_LENGTH), domain)
    session = session or load()
    if not session:
        return None
    return "%s%s.%s" % (
        str(session.get("correlation_id"))[:ID_LENGTH],
        _token(UNIQUE_LENGTH),
        session.get("domain"),
    )


def tool_env() -> Dict[str, str]:
    """The two names every tool gets. Empty when no callback host exists.

    Never registers and never reaches the network: a tool run must not wait on
    the callback service, and a deployment without one simply has no host to
    give.
    """
    host = callback_host()
    if not host:
        return {}
    return {TOOL_HOST_ENV: host, TOOL_URL_ENV: "http://%s/" % host}


# ------------------------------------------------------------------ polling
def _decrypt(aes_key_b64: str, payload: str, private_key) -> Dict[str, Any]:
    """One interaction: RSA for the key, AES-CTR for the record.

    The protocol wraps the AES key with RSA-OAEP(SHA-256) and the record with
    AES-CTR whose IV is the first block of the ciphertext. It is not GCM, and a
    tag check against this shape fails on every record.
    """
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = private_key.decrypt(
        base64.b64decode(aes_key_b64),
        padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    )
    blob = base64.b64decode(payload)
    iv, ciphertext = blob[:16], blob[16:]
    clear = Cipher(algorithms.AES(key), modes.CTR(iv)).decryptor().update(ciphertext)
    return json.loads(clear.decode("utf-8", "replace").strip())


def _poll_once(session: Dict[str, Any]) -> List[Dict[str, Any]]:
    url = "%s/poll?id=%s&secret=%s" % (
        str(session.get("server")).rstrip("/"),
        session.get("correlation_id"),
        session.get("secret_key"),
    )
    with urllib.request.urlopen(url, timeout=REQUEST_TIMEOUT) as response:
        payload = json.loads(response.read().decode("utf-8", "replace") or "{}")
    records = payload.get("data") or []
    if not records:
        return []
    pem = _open_private_key(session)
    if not pem:
        raise OastError(
            "interactions arrived but the private key that decrypts them is not readable "
            "on this deployment"
        )
    private_key = _private_key(pem)
    out: List[Dict[str, Any]] = []
    for record in records:
        try:
            out.append(_decrypt(payload.get("aes_key") or "", record, private_key))
        except Exception as exc:  # noqa: BLE001 - one unreadable record is not the batch
            out.append({"error": "%s: %s" % (type(exc).__name__, str(exc)[:120])})
    return out


def _summary(interaction: Dict[str, Any]) -> Dict[str, Any]:
    """What a reader needs from one interaction, and nothing more."""
    raw = str(interaction.get("raw-request") or "")
    return {
        "protocol": interaction.get("protocol"),
        "unique_id": interaction.get("unique-id"),
        "full_id": interaction.get("full-id"),
        "remote_address": interaction.get("remote-address"),
        "timestamp": interaction.get("timestamp"),
        "request_line": raw.split("\r\n", 1)[0][:200],
        "host": next(
            (line.split(":", 1)[1].strip() for line in raw.split("\r\n") if line.lower().startswith("host:")),
            "",
        )[:200],
    }


def poll(
    session: Optional[Dict[str, Any]] = None,
    *,
    attempts: int = 1,
    delay: float = 0.0,
) -> List[Dict[str, Any]]:
    """Read what came back, decrypted. Waits when asked to."""
    session = session or load()
    if not session:
        return []
    for attempt in range(max(1, attempts)):
        if attempt and delay:
            time.sleep(delay)
        try:
            found = _poll_once(session)
        except OastError:
            raise
        except Exception as exc:  # noqa: BLE001 - the caller decides what a failure means
            raise OastError("the callback service could not be polled: %s" % str(exc)[:200])
        if found:
            return [_summary(item) if "error" not in item else item for item in found]
    return []


# ------------------------------------------------------------------ the proof
def verify(session: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Ask for a callback and wait for it to come back.

    This is the check that the whole chain works: a host we were given, a request
    nobody else could have made, and the record of it arriving. It is not a
    vulnerability and it is not a finding; it is whether the service answers.
    """
    session = session or ensure()
    host = callback_host(session)
    if not host:
        raise OastError("no callback host is available on this deployment")
    token = "arsenal-verify-%s" % _token(10)
    url = "http://%s/%s" % (host, token)
    reached = None
    try:
        with urllib.request.urlopen(url, timeout=REQUEST_TIMEOUT) as response:
            reached = response.status
    except urllib.error.HTTPError as exc:
        reached = exc.code
    except Exception as exc:  # noqa: BLE001 - the callback service may refuse us
        reached = "%s: %s" % (type(exc).__name__, str(exc)[:120])
    found = poll(session, attempts=POLL_ATTEMPTS, delay=POLL_DELAY)
    matched = [item for item in found if token in json.dumps(item)]
    return {
        "server": session.get("server"),
        "domain": session.get("domain"),
        "correlation_id": session.get("correlation_id"),
        "host": host,
        "probe_url": url,
        "probe_status": reached,
        "interactions": found,
        "matched": bool(matched),
        "sealed": bool(session.get("sealed")),
    }


def main(argv: Optional[List[str]] = None) -> int:
    """`python -m engine.oast [--verify] [--deregister] [--json]`."""
    import argparse

    parser = argparse.ArgumentParser(description="The out-of-band callback host.")
    parser.add_argument("--verify", action="store_true", help="Ask for a callback and wait for it.")
    parser.add_argument("--register", action="store_true", help="Register a new session now.")
    parser.add_argument("--deregister", action="store_true", help="Give the id back.")
    parser.add_argument("--host", action="store_true", help="Print the host a tool would receive.")
    args = parser.parse_args(argv)

    try:
        if args.deregister:
            print(json.dumps({"deregistered": deregister()}))
            return 0
        if args.register:
            session = register()
            print(json.dumps({k: session[k] for k in ("server", "domain", "correlation_id", "sealed")}))
            return 0
        if args.host:
            print(json.dumps(tool_env()))
            return 0
        result = verify()
        print(json.dumps(result, indent=1))
        return 0 if result["matched"] else 1
    except OastError as exc:
        print(json.dumps({"error": str(exc)}))
        return 2


if __name__ == "__main__":  # pragma: no cover - the CLI is exercised by hand
    raise SystemExit(main())
