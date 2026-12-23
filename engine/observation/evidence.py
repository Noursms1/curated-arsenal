# -*- coding: utf-8 -*-
"""Evidence bytes, stored so a verdict can produce them again on demand.

A verdict that pins an evidence-set hash is only worth something if the bytes
behind that hash still exist and can be produced. A hash of a screenshot nobody
kept is a promise, not evidence - and a screenshot nobody encrypted is a
credential leak waiting for the first database dump.

So the store keeps three promises, and refuses rather than breaks any of them:

* **The bytes are kept, addressed by their own hash.** The evidence id is the
  sha256 of the plaintext, so a record that names it names exactly those bytes,
  and the same bytes stored twice are stored once.
* **They are encrypted at rest.** AES-GCM with a key from the environment; the
  evidence id is the associated data, so a ciphertext moved to another id fails
  to open. With no key configured the store refuses to write, because plaintext
  evidence is the failure this module exists to prevent.
* **They have an end.** Every record carries the retention rule it was stored
  under and the date it stops being kept. `purge()` deletes what has expired,
  and a legal deletion writes a tombstone that keeps the id and the reason so a
  verdict can still say what it judged and that it is gone.

What this module does not do: it does not decide what is evidence, and it does
not change a verdict. The loop hands it the response body; the verdict's
evidence set names the ids it returns.
"""

from __future__ import annotations

import datetime
import json
import os
import re
from typing import Any, Dict, Iterable, List, Optional

from engine.observation import canonical

SCHEMA = "arsenal-evidence/1"
TOMBSTONE_SCHEMA = "arsenal-evidence-tombstone/1"

ENV_DIR = "ARSENAL_EVIDENCE_DIR"
ENV_KEY = "ARSENAL_EVIDENCE_KEY"
DEFAULT_RETENTION_DAYS = 90
MAX_RETENTION_DAYS = 365
MAX_BYTES = 5 * 1024 * 1024

KINDS = ("response_body", "screenshot", "log", "other")
_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class EvidenceError(ValueError):
    """The store will not do what was asked, and says which promise it keeps."""


class NoKey(EvidenceError):
    """No encryption key is configured, so nothing may be written."""


class Missing(EvidenceError):
    """The record names bytes this store does not hold."""


def _now(moment: Optional[datetime.datetime] = None) -> datetime.datetime:
    return moment or datetime.datetime.now(datetime.timezone.utc)


def _iso(moment: datetime.datetime) -> str:
    return moment.isoformat(timespec="seconds").replace("+00:00", "Z")


def _key() -> bytes:
    raw = os.environ.get(ENV_KEY)
    if not raw:
        raise NoKey("no %s is configured: evidence is never written in plaintext" % ENV_KEY)
    try:
        key = bytes.fromhex(raw) if len(raw) == 64 else raw.encode("utf-8")
    except ValueError:
        raise NoKey("%s is not a hex key" % ENV_KEY)
    if len(key) != 32:
        raise NoKey("%s must be 32 bytes (64 hex characters)" % ENV_KEY)
    return key


def _cipher():
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    return AESGCM(_key())


class Store:
    """One directory of evidence, one key, one retention rule."""

    def __init__(self, root: Optional[str] = None, *, retention_days: int = DEFAULT_RETENTION_DAYS):
        self.root = root or os.environ.get(ENV_DIR) or os.path.join(
            os.path.expanduser("~"), ".arsenal", "evidence")
        if not 1 <= int(retention_days) <= MAX_RETENTION_DAYS:
            raise EvidenceError("retention_days is between 1 and %d" % MAX_RETENTION_DAYS)
        self.retention_days = int(retention_days)

    # --- paths ---------------------------------------------------------
    def _dir(self) -> str:
        os.makedirs(self.root, mode=0o700, exist_ok=True)
        return self.root

    def _blob_path(self, evidence_id: str) -> str:
        return os.path.join(self._dir(), evidence_id.replace(":", "-") + ".bin")

    def _record_path(self, evidence_id: str) -> str:
        return os.path.join(self._dir(), evidence_id.replace(":", "-") + ".json")

    # --- writing -------------------------------------------------------
    def put(self, data: bytes, *, kind: str = "response_body",
            submission_id: Optional[str] = None, run_id: Optional[str] = None,
            media_type: str = "application/octet-stream",
            now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
        if kind not in KINDS:
            raise EvidenceError("kind is one of %s" % ", ".join(KINDS))
        if not isinstance(data, (bytes, bytearray)):
            raise EvidenceError("evidence is bytes")
        payload = bytes(data)
        if not payload:
            raise EvidenceError("empty bytes are not evidence")
        if len(payload) > MAX_BYTES:
            raise EvidenceError("evidence over %d bytes is refused" % MAX_BYTES)
        evidence_id = canonical.hash_bytes(payload)
        stored_at = _now(now)
        record = {
            "schema": SCHEMA,
            "evidence_id": evidence_id,
            "bytes": len(payload),
            "media_type": media_type,
            "kind": kind,
            "submission_id": submission_id,
            "run_id": run_id,
            "stored_at": _iso(stored_at),
            "retention_days": self.retention_days,
            "retention_until": _iso(stored_at + datetime.timedelta(days=self.retention_days)),
            "ciphertext_sha256": None,
            "state": "stored",
        }
        path = self._blob_path(evidence_id)
        if os.path.exists(path):
            record["ciphertext_sha256"] = self._read_record(evidence_id).get("ciphertext_sha256")
            return record
        import os as _os

        nonce = _os.urandom(12)
        sealed = _cipher().encrypt(nonce, payload, evidence_id.encode("utf-8"))
        blob = nonce + sealed
        temporary = path + ".tmp"
        with open(temporary, "wb") as handle:
            handle.write(blob)
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)
        record["ciphertext_sha256"] = canonical.hash_bytes(blob)
        self._write_record(record)
        return record

    # --- reading -------------------------------------------------------
    def _read_record(self, evidence_id: str) -> Dict[str, Any]:
        try:
            with open(self._record_path(evidence_id), "r", encoding="utf-8") as handle:
                return json.load(handle)
        except (OSError, ValueError):
            raise Missing("no record for %s" % evidence_id)

    def get(self, evidence_id: str) -> bytes:
        """The plaintext, checked against the id the record names."""
        if not _ID_RE.match(evidence_id or ""):
            raise EvidenceError("%r is not an evidence id" % (evidence_id,))
        record = self._read_record(evidence_id)
        if record.get("state") == "deleted":
            raise Missing("%s was deleted: %s" % (evidence_id, record.get("deletion_reason")))
        try:
            with open(self._blob_path(evidence_id), "rb") as handle:
                blob = handle.read()
        except OSError:
            raise Missing("the bytes for %s are not in this store" % evidence_id)
        nonce, sealed = blob[:12], blob[12:]
        try:
            plaintext = _cipher().decrypt(nonce, sealed, evidence_id.encode("utf-8"))
        except Exception:
            raise EvidenceError("%s did not open with this key" % evidence_id)
        if canonical.hash_bytes(plaintext) != evidence_id:
            raise EvidenceError("%s opened to different bytes than its id names" % evidence_id)
        return plaintext

    def record(self, evidence_id: str) -> Dict[str, Any]:
        return self._read_record(evidence_id)

    def attach(self, evidence_id: str, run_id: str) -> Dict[str, Any]:
        """Say which run the bytes belong to, once the run has an id."""
        record = self._read_record(evidence_id)
        record["run_id"] = run_id
        self._write_record(record)
        return record

    def manifest(self, *, submission_id: Optional[str] = None) -> List[Dict[str, Any]]:
        rows = []
        for name in sorted(os.listdir(self._dir())):
            if not name.endswith(".json"):
                continue
            try:
                with open(os.path.join(self.root, name), "r", encoding="utf-8") as handle:
                    row = json.load(handle)
            except (OSError, ValueError):
                continue
            if submission_id and row.get("submission_id") != submission_id:
                continue
            rows.append(row)
        return rows

    # --- ending --------------------------------------------------------
    def delete(self, evidence_id: str, *, reason: str, now: Optional[datetime.datetime] = None) -> Dict[str, Any]:
        """A legal deletion: the bytes go, the fact that they existed does not."""
        if not (reason or "").strip():
            raise EvidenceError("a deletion carries the reason it happened")
        record = self._read_record(evidence_id)
        try:
            os.remove(self._blob_path(evidence_id))
        except OSError:
            pass
        record.update({"state": "deleted", "deleted_at": _iso(_now(now)),
                       "deletion_reason": reason, "ciphertext_sha256": None})
        self._write_record(record)
        return record

    def purge(self, *, now: Optional[datetime.datetime] = None) -> List[str]:
        """Delete what the retention rule says has expired, and say which ids went."""
        moment = _now(now)
        gone = []
        for row in self.manifest():
            if row.get("state") != "stored":
                continue
            until = row.get("retention_until")
            if not until:
                continue
            if datetime.datetime.fromisoformat(until.replace("Z", "+00:00")) <= moment:
                self.delete(row["evidence_id"], reason="retention expired", now=moment)
                gone.append(row["evidence_id"])
        return gone

    def verify(self, evidence_ids: Iterable[str]) -> List[str]:
        """Every way the store fails the verdict that named these ids."""
        problems = []
        for evidence_id in evidence_ids:
            try:
                plaintext = self.get(evidence_id)
            except EvidenceError as exc:
                problems.append(str(exc))
                continue
            if canonical.hash_bytes(plaintext) != evidence_id:
                problems.append("%s does not hash to its id" % evidence_id)
        return problems

    def _write_record(self, record: Dict[str, Any]) -> None:
        path = self._record_path(record["evidence_id"])
        temporary = path + ".tmp"
        with open(temporary, "w", encoding="utf-8") as handle:
            json.dump(record, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.chmod(temporary, 0o600)
        os.replace(temporary, path)


def tombstone(record: Dict[str, Any]) -> Dict[str, Any]:
    """What a verdict may still say about evidence that is gone."""
    return {
        "schema": TOMBSTONE_SCHEMA,
        "evidence_id": record.get("evidence_id"),
        "state": record.get("state"),
        "deleted_at": record.get("deleted_at"),
        "reason": record.get("deletion_reason"),
        "retention_days": record.get("retention_days"),
    }
