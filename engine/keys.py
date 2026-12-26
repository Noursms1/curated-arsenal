# -*- coding: utf-8 -*-
"""Per-caller API keys, stored in the repository as hashes.

config/api_keys.json holds one entry per caller:

    {
      "version": 1,
      "keys": [
        {
          "label": "nour-laptop",
          "sha256": "5f2c...",
          "created_at": "2026-12-15T19:00:00.000Z",
          "revoked": false,
          "note": "issued for the CLI"
        }
      ]
    }

Only the hash is committed. The app hashes the presented key and looks it up,
so revoking one caller is a one-line change that leaves everyone else alone,
and the repository never holds a usable secret.

Fail closed: a missing file, an unreadable file, or a file with no active key
means no request is authenticated. `scripts/add_key.py` issues a key and
appends its hash.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import threading
from typing import Any, Dict, List, Optional

from . import environment

KEYS_FILE = os.path.join("config", "api_keys.json")
PREVIEW_KEYS_FILE = os.path.join("config", "api_keys.preview.json")
MIN_KEY_LENGTH = 24
SHA256_LENGTH = 64


class KeyStoreError(Exception):
    """The key file is unusable."""


def hash_key(presented: str) -> str:
    return hashlib.sha256(presented.encode("utf-8")).hexdigest()


class KeyStore:
    """Read-only view over config/api_keys.json, cached on file mtime."""

    def __init__(self, path: Optional[str] = None, base_dir: Optional[str] = None):
        base = os.path.abspath(base_dir or os.getcwd())
        # A preview deployment must not accept a production key: the committed key file is
        # replaced there by one with no keys in it (engine/environment.py).
        if path is None and environment.is_preview():
            path = PREVIEW_KEYS_FILE
        configured = path or KEYS_FILE
        self.path = configured if os.path.isabs(configured) else os.path.join(base, configured)
        self._lock = threading.Lock()
        self._mtime: Optional[float] = None
        self._keys: List[Dict[str, Any]] = []
        self._error: Optional[str] = None

    def _load(self) -> None:
        with self._lock:
            try:
                mtime = os.path.getmtime(self.path)
            except OSError:
                self._keys, self._mtime, self._error = [], None, None
                return
            if self._mtime == mtime:
                return
            try:
                with open(self.path, "r", encoding="utf-8") as handle:
                    payload = json.load(handle)
                keys = self._parse(payload)
            except (OSError, ValueError, KeyStoreError) as exc:
                # A broken key file must never authenticate anyone.
                self._keys, self._mtime, self._error = [], mtime, str(exc)
                return
            self._keys, self._mtime, self._error = keys, mtime, None

    @staticmethod
    def _parse(payload: Any) -> List[Dict[str, Any]]:
        if not isinstance(payload, dict):
            raise KeyStoreError("key file must be a JSON object")
        raw_keys = payload.get("keys", [])
        if not isinstance(raw_keys, list):
            raise KeyStoreError("'keys' must be a list")
        keys: List[Dict[str, Any]] = []
        seen = set()
        for entry in raw_keys:
            if not isinstance(entry, dict):
                raise KeyStoreError("each key entry must be an object")
            label = str(entry.get("label") or "").strip()
            digest = str(entry.get("sha256") or "").strip().lower()
            if not label:
                raise KeyStoreError("a key entry has no label")
            if label in seen:
                raise KeyStoreError("duplicate key label: %s" % label)
            seen.add(label)
            if len(digest) != SHA256_LENGTH or any(
                character not in "0123456789abcdef" for character in digest
            ):
                raise KeyStoreError("key %s has no valid sha256 hash" % label)
            keys.append(
                {
                    "label": label,
                    "sha256": digest,
                    "created_at": entry.get("created_at"),
                    "revoked": bool(entry.get("revoked", False)),
                    "note": entry.get("note"),
                }
            )
        return keys

    def reload(self) -> None:
        self._mtime = None
        self._load()

    @property
    def keys(self) -> List[Dict[str, Any]]:
        self._load()
        return self._keys

    @property
    def load_error(self) -> Optional[str]:
        self._load()
        return self._error

    @property
    def active_keys(self) -> List[Dict[str, Any]]:
        return [key for key in self.keys if not key.get("revoked")]

    def summary(self) -> Dict[str, Any]:
        """Non-sensitive shape: labels only, never a hash."""
        keys = self.keys
        return {
            "configured": bool(self.active_keys),
            "key_count": len(keys),
            "active_count": len(self.active_keys),
            "revoked_count": len(keys) - len(self.active_keys),
            "labels": [key["label"] for key in self.active_keys],
            "load_error": self._error,
        }

    def counts(self) -> Dict[str, Any]:
        """Counts only, for the public health endpoint: no label, no hash.

        `summary()` is for the admin surface, where a label is the thing the
        operator acts on. The public endpoint is not that surface: a label is a
        name the owner gave a key, and a name is not a count.
        """
        keys = self.keys
        active = self.active_keys
        return {
            "configured": bool(active),
            "key_count": len(keys),
            "active_count": len(active),
            "revoked_count": len(keys) - len(active),
            "load_error": self._error,
        }

    def lookup(self, presented: str) -> Optional[str]:
        """Return the label for a presented key, or None."""
        if not isinstance(presented, str):
            return None
        candidate = presented.strip()
        if len(candidate) < MIN_KEY_LENGTH:
            return None
        digest = hash_key(candidate)
        match: Optional[str] = None
        for key in self.active_keys:
            # Compare every entry so timing does not reveal which one matched.
            if hmac.compare_digest(digest, key["sha256"]):
                match = key["label"]
        return match
