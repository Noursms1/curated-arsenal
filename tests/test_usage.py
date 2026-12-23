# -*- coding: utf-8 -*-
"""What each key did: the record, its bounds, and that it never fails a call."""
from __future__ import annotations

import json

import pytest

from engine import access, usage


class _Store:
    kind = "memory"

    def __init__(self):
        self.doc = None

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = json.loads(json.dumps(doc))


class _Broken:
    kind = "memory"

    def load_doc(self):
        return None

    def save_doc(self, doc):
        raise access.StateUnavailable("the store is read-only")


def test_a_run_leaves_one_entry_with_the_label_tool_target_and_outcome():
    book = usage.Usage(_Store())
    entry = book.record(label="pentester.rs0n", caller_id="key:pentester.rs0n",
                        route="api_run_tool", tool="crtsh", target="in-scope.test",
                        outcome="ok", http_status=200, verdict="found", scan_id="scan_1",
                        at="2026-12-22T10:00:00Z")
    assert entry["label"] == "pentester.rs0n"
    assert entry["tool"] == "crtsh"
    assert entry["target"] == "in-scope.test"
    assert entry["outcome"] == "ok"
    assert entry["verdict"] == "found"
    assert entry["kind"] == "run"
    # No key, no hash: the record says who and what, never the credential.
    assert "key" not in json.dumps(entry).replace("caller_id", "").replace("key:", "")


def test_a_refusal_is_its_own_kind_of_entry():
    book = usage.Usage(_Store())
    book.record(kind="refused", label="a", tool="crtsh", outcome="scope_denied",
                http_status=403)
    rows = book.entries(kind="refused")
    assert len(rows) == 1 and rows[0]["outcome"] == "scope_denied"


def test_entries_are_newest_first_and_narrowed_by_label():
    book = usage.Usage(_Store())
    book.record(label="a", tool="one", at="2026-12-22T10:00:00Z")
    book.record(label="b", tool="two", at="2026-12-22T11:00:00Z")
    book.record(label="a", tool="three", at="2026-12-22T12:00:00Z")
    assert [row["tool"] for row in book.entries(label="a")] == ["three", "one"]
    assert [row["tool"] for row in book.entries()] == ["three", "two", "one"]
    assert book.entries(limit=1)[0]["tool"] == "three"


def test_the_counts_answer_what_a_label_did():
    book = usage.Usage(_Store())
    book.record(label="a", tool="one", outcome="ok")
    book.record(label="a", tool="two", outcome="ok")
    book.record(kind="refused", label="b", tool="three", outcome="scope_denied")
    counts = book.counts()
    assert counts["by_label"] == {"a": 2, "b": 1}
    assert counts["by_outcome"] == {"ok": 2, "scope_denied": 1}
    assert counts["total"] == 3


def test_the_record_is_bounded_and_says_what_it_dropped(monkeypatch):
    monkeypatch.setattr(usage, "MAX_ENTRIES", 3)
    book = usage.Usage(_Store())
    for index in range(5):
        book.record(label="a", tool="tool-%d" % index, at="2026-12-22T1%d:00:00Z" % index)
    assert [row["tool"] for row in book.entries()] == ["tool-4", "tool-3", "tool-2"]
    assert book.storage()["dropped"] == 2
    assert book.storage()["entries_kept"] == 3


def test_a_store_that_cannot_be_written_never_fails_the_call():
    book = usage.Usage(_Broken())
    assert book.record(label="a", tool="one") is None
    assert book.entries() == []
