# -*- coding: utf-8 -*-
"""Artefact intake: receive the bytes, keep them, and never open them.

An Android application or a file for examination arrives from outside and is
untrusted by definition. The web server's only job is to receive it, hash it,
store it in quarantine and hand out a reference; it does not unzip it, does not
parse it and does not execute it. Identity extraction is a separate step with
its own caps (engine/identity.py), and it runs on the stored copy.

Three things are decided here, and each has a refusal that a test proves:

* **Size.** A body over the cap is refused before it is hashed or stored. The
  cap is under the hosting platform's request body limit on purpose: a limit the
  platform enforces for us is a 413 with no record, and a limit we enforce is a
  record that says what was refused.
* **Type.** The type is read from a fixed header window, never from the client's
  declaration and never from the extension. An unknown type is refused, because
  a quarantine that accepts anything is a file share.
* **Provenance.** Every record says where the artefact came from, and hunter
  upload is recorded as the weakest of the three. The strength is a value in the
  record, not a sentence in a report.

The store is an interface with one local implementation. Which real backend
holds quarantined artefacts is a decision with a price on it, so it is not made
here: `storage_from_env()` refuses to guess and names what is missing.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import time
import uuid
from typing import Any, Dict, List, Optional

# Under the 4.5 MB request body ceiling most serverless hosts apply, so the
# refusal is ours and is recorded rather than the platform's 413.
MAX_ARTEFACT_BYTES = 4 * 1024 * 1024

# How many bytes are read to decide a type. Nothing beyond this window is read
# at intake, which is what "the server does not open the artefact" means here.
SNIFF_BYTES = 16

FETCH_TTL_SECONDS = 300
STORE_KEY_SUFFIX = ":artefacts"

# Provenance, weakest last. `store` is an official store source and is as strong
# as a program-provided build; a hunter upload is the weakest and is labelled.
PROVENANCE_STRENGTH = {"program_provided": "strong", "store": "strong", "hunter_upload": "weak"}
PROVENANCES = tuple(PROVENANCE_STRENGTH)

# A type is (name, magic at offset 0). ZIP is checked further by the identity
# step, which is the only place a container is opened.
_TYPES = (
    ("apk_or_zip", b"PK\x03\x04"),
    ("pdf", b"%PDF"),
    ("png", b"\x89PNG\r\n\x1a\n"),
    ("jpeg", b"\xff\xd8\xff"),
)
ALLOWED_TYPES = tuple(name for name, _ in _TYPES)


class ArtefactError(Exception):
    """A refusal or a failure, with a code a caller can act on."""

    def __init__(self, code: str, message: str, http_status: int = 400):
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


def detect_type(head: bytes) -> Optional[str]:
    """The type from the leading bytes, or None. The extension is never used."""
    for name, magic in _TYPES:
        if head.startswith(magic):
            return name
    return None


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


# Two areas, and they are not the same promise. Quarantine holds what was
# received and nothing else; it is short-lived, and a lifecycle rule deletes it.
# The vault holds what a report may rest on: long-lived, narrower access, and the
# web token never reaches it. One provider interface, two areas, so a backend
# swap is a class and not a rewrite.
QUARANTINE = "quarantine"
VAULT = "vault"
AREAS = (QUARANTINE, VAULT)

QUARANTINE_RETENTION_DAYS = 14
VAULT_RETENTION_DAYS = 365


class StorageProvider:
    """The interface a backend implements. Keys are content hashes."""

    def put(self, area: str, key: str, data: bytes) -> None:
        raise NotImplementedError

    def get(self, area: str, key: str) -> bytes:
        raise NotImplementedError

    def size(self, area: str, key: str) -> int:
        raise NotImplementedError

    def exists(self, area: str, key: str) -> bool:
        raise NotImplementedError

    def delete(self, area: str, key: str) -> None:
        raise NotImplementedError

    def presign_get(self, area: str, key: str, ttl: int) -> Dict[str, Any]:
        """A short-lived URL for one object, signed by the provider itself.

        A provider that can sign its own URLs returns one here, and the caller
        receives a link rather than a bucket token. A provider that cannot sign
        says so instead of pretending, and the app issues its own token.
        """
        raise ArtefactError(
            "presign_not_supported",
            "This provider cannot sign its own URLs; the app issues a token instead.",
            501,
        )


class LocalStorageProvider(StorageProvider):
    """A directory per area on the machine running the app.

    For development and tests, and it says so: a serverless deployment has no
    persistent disk, so `storage_from_env()` names the decision rather than
    letting a deployment discover it.
    """

    def __init__(self, path: str):
        self.path = path

    def _path(self, area: str, key: str) -> str:
        if area not in AREAS:
            raise ArtefactError("invalid_area", "Unknown storage area %r." % (area,), 500)
        # A key is a content hash, so nothing in it can climb out of the store.
        if not key or "/" in key or "\\" in key or key.startswith("."):
            raise ArtefactError("invalid_key", "Artefact key is not a plain name.", 500)
        return os.path.join(self.path, area, key)

    def put(self, area: str, key: str, data: bytes) -> None:
        target = self._path(area, key)
        # The directory is made on the first write, not when the provider is
        # built: a refused upload must leave the store as it found it.
        os.makedirs(os.path.dirname(target), exist_ok=True)
        temporary = target + ".part"
        with open(temporary, "wb") as handle:
            handle.write(data)
        os.chmod(temporary, 0o600)
        os.replace(temporary, target)

    def get(self, area: str, key: str) -> bytes:
        try:
            with open(self._path(area, key), "rb") as handle:
                return handle.read()
        except OSError as exc:
            raise ArtefactError("artefact_missing", "The stored artefact could not be read: %s" % exc, 410)

    def size(self, area: str, key: str) -> int:
        try:
            return os.path.getsize(self._path(area, key))
        except OSError as exc:
            raise ArtefactError("artefact_missing", "The stored artefact could not be read: %s" % exc, 410)

    def exists(self, area: str, key: str) -> bool:
        return os.path.exists(self._path(area, key))

    def delete(self, area: str, key: str) -> None:
        try:
            os.remove(self._path(area, key))
        except FileNotFoundError:
            return

    def prune(self, area: str = QUARANTINE, *, retention_days: Optional[int] = None,
              now: Optional[float] = None) -> list:
        """Delete objects in an area that are older than its retention.

        The real backend does this with a bucket lifecycle rule; this does it by
        mtime so the rule is exercised by a test rather than trusted from a
        console. Quarantine is the area that expires; pruning the vault is
        possible but is not something a schedule should do by accident.
        """
        days = QUARANTINE_RETENTION_DAYS if retention_days is None else int(retention_days)
        cutoff = (now if now is not None else time.time()) - days * 86400
        removed = []
        directory = os.path.join(self.path, area)
        if not os.path.isdir(directory):
            return removed
        for name in sorted(os.listdir(directory)):
            if name.endswith(".part"):
                continue
            if os.path.getmtime(os.path.join(directory, name)) < cutoff:
                os.remove(os.path.join(directory, name))
                removed.append(name)
        return removed


def storage_from_env() -> StorageProvider:
    """The configured provider, or a refusal that names the decision outstanding.

    `ARSENAL_ARTEFACT_STORE=local` plus `ARSENAL_ARTEFACT_DIR` is the only
    combination this build can honour. A remote backend is a storage decision
    with a price and a commitment attached, so it is not guessed here.
    """
    kind = (os.environ.get("ARSENAL_ARTEFACT_STORE") or "local").strip().lower()
    if kind == "local":
        path = os.environ.get("ARSENAL_ARTEFACT_DIR") or os.path.join(
            os.path.dirname(os.environ.get("ARSENAL_STATE_PATH") or "/tmp/arsenal-state.json"),
            "artefacts",
        )
        return LocalStorageProvider(path)
    raise ArtefactError(
        "store_not_configured",
        "Artefact store %r is not implemented in this build: the durable store is a decision "
        "about cost and retention that has not been made." % kind,
        503,
    )


def lifecycle_rules() -> Dict[str, Any]:
    """The retention, as data, so a backend can be configured from it.

    Quarantine expires; the vault is long-lived and narrower. R2 applies these
    as bucket lifecycle rules; the local provider applies them in `prune()`.
    Neither is a lock: deletion protection in a bucket is protection against
    accident, and authenticity lives in the manifest and the anchor.
    """
    return {
        "areas": {
            QUARANTINE: {"expire_after_days": QUARANTINE_RETENTION_DAYS, "public": False},
            VAULT: {"expire_after_days": VAULT_RETENTION_DAYS, "public": False},
        },
        "applies_to": "every object in the area, by prefix",
    }


def fetch_verified(provider: StorageProvider, record: Dict[str, Any], *,
                   area: str = QUARANTINE) -> bytes:
    """The stored bytes, after checking them against the hash the record holds.

    The hash is verified on the way out, not only on the way in: a store that
    returns different bytes than it was given is the failure this catches, and
    the caller is refused rather than handed the wrong artefact.
    """
    data = provider.get(area, record.get("stored_key") or record.get("sha256"))
    if sha256_of(data) != record.get("sha256"):
        raise ArtefactError(
            "hash_mismatch",
            "The stored bytes do not hash to the artefact's hash; they are not handed on.",
            409,
        )
    return data


def promote(provider: StorageProvider, record: Dict[str, Any], *,
            area: str = VAULT) -> Dict[str, Any]:
    """Copy a received artefact into the vault, and say where it went.

    Quarantine is short-lived by rule, so anything a report may rest on has to be
    copied somewhere that is not on a deletion clock. The copy is verified on the
    way in, for the same reason the fetch is verified on the way out.
    """
    data = fetch_verified(provider, record, area=QUARANTINE)
    provider.put(area, record["sha256"], data)
    if provider.get(area, record["sha256"]) != data:
        raise ArtefactError("promote_failed", "The vault copy does not match what was stored.", 500)
    return {"area": area, "key": record["sha256"], "sha256": record["sha256"], "size": len(data)}


def book_store_from_env():
    """The record store, under a key of its own beside the access state.

    Same shape as the run history's: Redis in production, a JSON document next
    to the access state locally. Artefact records do not share a document with
    callers, so a bad artefact record cannot take the key store down with it.
    """
    from engine import access

    base = access.state_store_from_env()
    if getattr(base, "kind", "") == "redis":
        return access.RedisRestStateStore(base.url, base.token, "%s:artefacts" % base.prefix)
    return access.FileStateStore(base.path + ".artefacts.json")


def owner_of(record: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Who an artefact belongs to, or None for one recorded before owners existed.

    Same shape and same rule as `engine.history.owner_of`: the caller id the
    access layer resolved and the key label a person reads. A record with no
    owner is not public - it is an artefact nobody has claimed, which the admin
    view reads and a caller does not.
    """
    owner = (record or {}).get("owner")
    if not isinstance(owner, dict):
        return None
    label = str(owner.get("label") or "").strip()
    caller_id = str(owner.get("id") or "").strip()
    if not label and not caller_id:
        return None
    return {"id": caller_id or label, "label": label or caller_id}


class ArtefactBook:
    """The records, kept on a store of their own beside the access state.

    Records are separate from the bytes on purpose: the bytes may live in a
    different system from the metadata, and a record that survives the bytes is
    what lets a run say which artefact it was authorised for.
    """

    DOC_VERSION = 1
    MAX_RECORDS = 500
    # How many ownership assignments to keep. Each one names who, when and to
    # whom; the list is trimmed from the oldest so a busy deployment cannot grow
    # the record document without a bound.
    MAX_CLAIMS = 100

    def __init__(self, store: Any = None):
        self._store = store or book_store_from_env()

    def _load(self) -> Dict[str, Any]:
        try:
            document = self._store.load_doc()
        except Exception:  # noqa: BLE001 - an unreadable store is an empty one
            document = None
        if not isinstance(document, dict):
            return {"version": self.DOC_VERSION, "artefacts": []}
        document.setdefault("version", self.DOC_VERSION)
        if not isinstance(document.get("artefacts"), list):
            document["artefacts"] = []
        return document

    def _save(self, document: Dict[str, Any]) -> None:
        records = document.get("artefacts") or []
        if len(records) > self.MAX_RECORDS:
            document["artefacts"] = records[-self.MAX_RECORDS:]
        self._store.save_doc(document)

    def add(self, record: Dict[str, Any]) -> Dict[str, Any]:
        document = self._load()
        document["artefacts"].append(record)
        self._save(document)
        return record

    def get(self, artefact_id: str) -> Optional[Dict[str, Any]]:
        for record in self._load().get("artefacts") or []:
            if record.get("artefact_id") == artefact_id:
                return record
        return None

    def update(self, artefact_id: str, fields: Dict[str, Any]) -> Dict[str, Any]:
        document = self._load()
        for record in document.get("artefacts") or []:
            if record.get("artefact_id") == artefact_id:
                record.update(fields)
                self._save(document)
                return record
        raise ArtefactError("artefact_not_found", "No artefact with that id.", 404)

    def all(self) -> list:
        return list(self._load().get("artefacts") or [])

    def claim_unowned(self, owner: Dict[str, Any], *, actor: Optional[str] = None,
                      at: Optional[str] = None) -> Dict[str, Any]:
        """Give every artefact recorded before owners existed to one caller.

        The same decision `engine.history.claim_unowned` makes for runs: an
        artefact with no owner is admin-only until it is claimed, and claiming it
        is the admin saying whose it is. Running it twice is safe and says so:
        the second call finds nothing unowned and reports zero.

        Only an unowned artefact is ever moved. One that already has an owner is
        skipped here, so this route cannot take an artefact from one caller and
        give it to another: that would be a different act with a different
        decision behind it, and it is not this one.

        Every assignment that moves anything is written down: who did it, when,
        to whom, and which artefacts moved. An assignment nobody can look up
        afterwards is indistinguishable from a change to the records.
        """
        cleaned = owner_of({"owner": owner})
        if cleaned is None or not cleaned.get("label"):
            raise ArtefactError("invalid_request", "a claim needs a caller label", 400)
        document = self._load()
        moved: List[str] = []
        for index, record in enumerate(document["artefacts"]):
            if owner_of(record) is not None:
                continue
            document["artefacts"][index] = dict(record, owner=cleaned)
            moved.append(str(record.get("artefact_id") or ""))
        assignment = None
        if moved:
            assignment = {
                "at": at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
                "actor": actor or "admin",
                "owner": cleaned,
                "artefact_ids": moved,
                "count": len(moved),
            }
            document.setdefault("claims", []).append(assignment)
            document["claims"] = document["claims"][-self.MAX_CLAIMS:]
            self._save(document)
        return {"owner": cleaned, "artefacts_claimed": len(moved), "assignment": assignment}


def receive(
    data: bytes,
    *,
    provenance: str,
    source_reference: Optional[str] = None,
    filename: Optional[str] = None,
    declared_type: Optional[str] = None,
    provider: Optional[StorageProvider] = None,
    now: Optional[float] = None,
    owner: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Hash, store and describe the bytes. Nothing here opens the artefact.

    The order matters: size, then type, then hash, then store. A refusal at any
    step happens before the next one, so a refused upload never reaches the
    store and never gets a record that looks like a received artefact.
    """
    if provenance not in PROVENANCES:
        raise ArtefactError("provenance_required", "provenance must be one of %s." % (", ".join(PROVENANCES),))
    if not data:
        raise ArtefactError("empty_artefact", "The upload carried no bytes.")
    if len(data) > MAX_ARTEFACT_BYTES:
        raise ArtefactError(
            "artefact_too_large",
            "The artefact is %d bytes; the cap is %d." % (len(data), MAX_ARTEFACT_BYTES),
            413,
        )
    detected = detect_type(data[:SNIFF_BYTES])
    if detected is None:
        raise ArtefactError(
            "unsupported_type",
            "The first %d bytes match no type this build accepts (%s). The type is read from "
            "the bytes, not from the name or the declared type." % (SNIFF_BYTES, ", ".join(ALLOWED_TYPES)),
            415,
        )
    if declared_type and declared_type.strip().lower() not in (detected, "apk" if detected == "apk_or_zip" else detected):
        # A declaration that disagrees with the bytes is recorded, not trusted:
        # the record keeps both, and the detected value is the one that counts.
        declared_note = "declared %r, detected %r" % (declared_type, detected)
    else:
        declared_note = None

    digest = sha256_of(data)
    provider = provider or storage_from_env()
    provider.put(QUARANTINE, digest, data)
    received_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now if now is not None else time.time()))
    record = {
        "artefact_id": "art_%s" % uuid.uuid4().hex[:20],
        "sha256": digest,
        "size": len(data),
        "detected_type": detected,
        "declared_type": declared_type or None,
        "declared_type_note": declared_note,
        "filename": (filename or None),
        "provenance": provenance,
        "provenance_strength": PROVENANCE_STRENGTH[provenance],
        "source_reference": (source_reference or None),
        "received_at": received_at,
        "stored_key": digest,
        "area": QUARANTINE,
        "opened": False,
        "identity": None,
        # Who uploaded it. A record written before this field existed has no
        # owner, which is a fact about the record and not a permission.
        "owner": owner_of({"owner": owner}),
    }
    if provenance == "hunter_upload" and not source_reference:
        record["provenance_note"] = "hunter upload with no source reference: the weakest provenance, unlabelled source"
    return record


def _signing_key(secret: Optional[str] = None) -> bytes:
    value = secret or os.environ.get("ARSENAL_ARTEFACT_SECRET") or ""
    if not value:
        raise ArtefactError(
            "fetch_secret_missing",
            "No fetch secret is configured (ARSENAL_ARTEFACT_SECRET), so no fetch token can be issued.",
            503,
        )
    return value.encode("utf-8")


def _token(artefact_id: str, digest: str, expires_at: int, secret: Optional[str] = None,
           area: str = QUARANTINE) -> str:
    message = "%s:%s:%s:%d" % (area, artefact_id, digest, expires_at)
    return hmac.new(_signing_key(secret), message.encode("utf-8"), hashlib.sha256).hexdigest()


def signed_fetch(record: Dict[str, Any], *, area: str = QUARANTINE, ttl: int = FETCH_TTL_SECONDS,
                 secret: Optional[str] = None, now: Optional[float] = None) -> Dict[str, Any]:
    """A short-lived URL the execution host can use to fetch the stored bytes.

    The token binds the artefact id, its hash and the expiry, so a token issued
    for one artefact cannot fetch another and cannot outlive its window.
    """
    expires_at = int((now if now is not None else time.time()) + max(1, min(ttl, FETCH_TTL_SECONDS)))
    if area != QUARANTINE:
        raise ArtefactError(
            "vault_not_served",
            "The vault is not served through the web token; it has its own narrower access.",
            403,
        )
    token = _token(record["artefact_id"], record["sha256"], expires_at, secret, area=area)
    return {
        "artefact_id": record["artefact_id"],
        "area": area,
        "expires_at": expires_at,
        "expires_in": expires_at - int(now if now is not None else time.time()),
        "token": token,
        "path": "/api/artefacts/%s/content" % record["artefact_id"],
    }


def verify_fetch(record: Dict[str, Any], token: str, expires_at: int, *,
                 area: str = QUARANTINE, secret: Optional[str] = None,
                 now: Optional[float] = None) -> None:
    """Refuse a fetch that is expired, or whose token was not issued for this record."""
    current = int(now if now is not None else time.time())
    if int(expires_at) < current:
        raise ArtefactError("fetch_expired", "The fetch token has expired.", 403)
    expected = _token(record["artefact_id"], record["sha256"], int(expires_at), secret, area=area)
    if not hmac.compare_digest(expected, token or ""):
        raise ArtefactError("fetch_denied", "The fetch token does not match this artefact.", 403)
