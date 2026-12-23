# -*- coding: utf-8 -*-
"""Evidence storage: the bytes exist, they are encrypted, and they have an end.

A verdict pins an evidence-set hash. These tests are about the three ways that
pin can be worthless: the bytes were never kept, they were kept in plaintext, or
they are gone without a record saying so.
"""
from __future__ import annotations

import datetime
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.observation import canonical, evidence  # noqa: E402

KEY = "11" * 32


@pytest.fixture
def store(tmp_path, monkeypatch):
    monkeypatch.setenv(evidence.ENV_KEY, KEY)
    return evidence.Store(str(tmp_path / "evidence"), retention_days=30)


def test_the_bytes_come_back_and_their_id_is_their_hash(store):
    record = store.put(b"hello zqx", kind="response_body", submission_id="sub-1",
                       run_id="run_1", media_type="text/plain")
    assert record["evidence_id"] == canonical.hash_bytes(b"hello zqx")
    assert store.get(record["evidence_id"]) == b"hello zqx"
    assert store.verify([record["evidence_id"]]) == []


def test_nothing_is_written_without_a_key(tmp_path, monkeypatch):
    monkeypatch.delenv(evidence.ENV_KEY, raising=False)
    unkeyed = evidence.Store(str(tmp_path / "evidence"))
    with pytest.raises(evidence.NoKey):
        unkeyed.put(b"hello")


def test_the_file_on_disk_is_not_the_plaintext(store):
    record = store.put(b"hello zqx")
    path = store._blob_path(record["evidence_id"])
    with open(path, "rb") as handle:
        blob = handle.read()
    assert b"hello zqx" not in blob
    assert oct(os.stat(path).st_mode)[-3:] == "600"


def test_the_same_bytes_are_stored_once(store):
    first = store.put(b"hello zqx")
    second = store.put(b"hello zqx", run_id="run_2")
    assert first["evidence_id"] == second["evidence_id"]
    assert len([row for row in store.manifest() if row["state"] == "stored"]) == 1


def test_a_ciphertext_moved_to_another_id_does_not_open(store):
    record = store.put(b"hello zqx")
    other = canonical.hash_bytes(b"other bytes")
    os.replace(store._blob_path(record["evidence_id"]), store._blob_path(other))
    with pytest.raises(evidence.EvidenceError):
        store.get(other)


def test_the_retention_rule_is_recorded_and_expiry_removes_the_bytes(store):
    record = store.put(b"hello zqx", now=datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc))
    assert record["retention_days"] == 30
    assert record["retention_until"].startswith("2026-01-31")
    gone = store.purge(now=datetime.datetime(2026, 2, 1, tzinfo=datetime.timezone.utc))
    assert gone == [record["evidence_id"]]
    with pytest.raises(evidence.Missing):
        store.get(record["evidence_id"])
    assert store.record(record["evidence_id"])["state"] == "deleted"


def test_a_legal_deletion_keeps_the_fact_and_drops_the_bytes(store):
    record = store.put(b"hello zqx")
    deleted = store.delete(record["evidence_id"], reason="subject request")
    assert deleted["state"] == "deleted"
    assert deleted["deletion_reason"] == "subject request"
    assert not os.path.exists(store._blob_path(record["evidence_id"]))
    with pytest.raises(evidence.Missing):
        store.get(record["evidence_id"])
    assert evidence.tombstone(deleted)["evidence_id"] == record["evidence_id"]


def test_a_deletion_without_a_reason_is_refused(store):
    record = store.put(b"hello zqx")
    with pytest.raises(evidence.EvidenceError):
        store.delete(record["evidence_id"], reason="  ")


def test_a_verdict_can_produce_the_bytes_behind_its_evidence_set(store):
    from engine.observation import pins

    record = store.put(b"hello zqx", run_id="run_1")
    evidence_set = pins.evidence_set(["run_1"], [record["evidence_id"]])
    assert canonical.is_digest(evidence_set)
    assert store.get(record["evidence_id"]) == b"hello zqx"


def test_the_manifest_says_what_is_held_for_a_submission(store):
    store.put(b"one", submission_id="sub-1")
    store.put(b"two", submission_id="sub-2")
    held = store.manifest(submission_id="sub-1")
    assert len(held) == 1
    assert json.dumps(held[0]).count("evidence_id") == 1


def test_the_loop_stores_the_response_and_the_verdict_pins_it(tmp_path, monkeypatch):
    """The evidence set names bytes the store can produce again."""
    from engine.observation import claims, loop, pins

    monkeypatch.setenv(evidence.ENV_KEY, KEY)
    store = evidence.Store(str(tmp_path / "evidence"), retention_days=7)
    profile = {"handle": "pct-nsm", "automation": {"state": "allowed"},
               "identification": {"state": "not_stated"}, "ineligible": []}
    rep = loop.reproduction(submission_id="sub-ev", program="pct-nsm",
                            target="https://in-scope.test/", class_id="hardcoded_secret",
                            claim="the page answers with HTML",
                            observed_when={"kind": "body_contains", "value": "<!DOCTYPE html>"})
    previous = claims.first("sub-ev", pins=pins.collect(entry="pct-nsm",
                                                        evidence=pins.evidence_set()),
                            at="2026-12-24T00:00:00Z", engine_version="e1")
    result = loop.observe(rep, previous=previous, profile=profile,
                          assets=[{"type": "exact", "value": "in-scope.test"}],
                          policy_text="owner-authorised", policy_source="test",
                          scope_source="test", reader="test", rate_limit_per_minute=6,
                          send=lambda request: {"status": 200,
                                                "headers": {"content-type": "text/html"},
                                                "body": b"<!DOCTYPE html><p>hi"},
                          sleep=lambda seconds: None, at="2026-12-24T00:00:01Z",
                          store=store)
    held = result["evidence"]
    assert held and held["evidence_id"] == canonical.hash_bytes(b"<!DOCTYPE html><p>hi")
    assert store.get(held["evidence_id"]) == b"<!DOCTYPE html><p>hi"
    assert result["verdict"]["state"] == "supported"
    assert held["run_id"] == result["run"]["run_id"]
