# -*- coding: utf-8 -*-
"""Per-caller keys: hashes only, revocable one at a time, fail closed."""
from __future__ import annotations

import json
import os

from engine.keys import KeyStore, hash_key

from conftest import REVOKED_KEY, TEST_KEY


def test_lookup_returns_the_label(key_store):
    assert key_store.lookup(TEST_KEY) == "test-caller"


def test_unknown_key_is_refused(key_store):
    assert key_store.lookup("some-other-key-0123456789abcdef") is None


def test_revoked_key_is_refused(key_store):
    assert key_store.lookup(REVOKED_KEY) is None
    assert "retired-caller" not in key_store.summary()["labels"]


def test_short_key_is_refused(key_store):
    assert key_store.lookup("short") is None
    assert key_store.lookup("") is None
    assert key_store.lookup(None) is None


def test_summary_never_carries_a_hash(key_store):
    summary = key_store.summary()
    assert summary["active_count"] == 1
    assert summary["revoked_count"] == 1
    assert summary["labels"] == ["test-caller"]
    assert hash_key(TEST_KEY) not in json.dumps(summary)


def test_missing_key_file_authorises_nothing(tmp_path):
    store = KeyStore(str(tmp_path / "nope.json"))
    assert store.active_keys == []
    assert store.lookup(TEST_KEY) is None
    assert store.summary()["configured"] is False


def test_broken_key_file_authorises_nothing(tmp_path):
    path = tmp_path / "broken.json"
    path.write_text("{not json", encoding="utf-8")
    store = KeyStore(str(path))
    assert store.active_keys == []
    assert store.lookup(TEST_KEY) is None
    assert store.load_error


def test_key_entry_without_a_valid_hash_is_a_config_error(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(
        json.dumps({"keys": [{"label": "x", "sha256": "abc"}]}), encoding="utf-8"
    )
    store = KeyStore(str(path))
    assert store.load_error
    assert store.active_keys == []


def test_duplicate_labels_are_a_config_error(tmp_path):
    payload = {
        "keys": [
            {"label": "x", "sha256": hash_key("a" * 32)},
            {"label": "x", "sha256": hash_key("b" * 32)},
        ]
    }
    path = tmp_path / "dup.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    assert KeyStore(str(path)).load_error


def test_the_committed_key_file_holds_no_usable_secret():
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(base, "config", "api_keys.json"), encoding="utf-8") as handle:
        payload = json.load(handle)
    for entry in payload["keys"]:
        assert len(entry["sha256"]) == 64
        assert entry.get("key") is None
