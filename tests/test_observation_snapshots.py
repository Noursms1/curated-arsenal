# -*- coding: utf-8 -*-
"""A policy blob is not a snapshot: one text, many readings, each with its provenance."""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.observation import snapshots  # noqa: E402

TEXT = "Automated scanning is permitted with the header X-HackerOne-Research."


def test_the_same_text_is_stored_once():
    first = snapshots.blob(TEXT)
    second = snapshots.blob(TEXT)
    assert first["hash"] == second["hash"]
    assert snapshots.read_blob(first) == TEXT


def test_two_readings_of_one_text_are_two_snapshots():
    stored = snapshots.blob(TEXT)
    monday = snapshots.snapshot(stored, program="wolt", source="hackerone",
                                read_at="2026-12-22T10:00:00Z", reader="agent")
    tuesday = snapshots.snapshot(stored, program="wolt", source="hackerone",
                                 read_at="2026-12-23T10:00:00Z", reader="agent")
    assert monday["blob"] == tuesday["blob"] == stored["hash"]
    assert monday["snapshot_id"] != tuesday["snapshot_id"]


def test_two_readers_of_one_text_are_two_snapshots():
    stored = snapshots.blob(TEXT)
    by_agent = snapshots.snapshot(stored, program="wolt", source="hackerone",
                                  read_at="2026-12-23T10:00:00Z", reader="agent")
    by_human = snapshots.snapshot(stored, program="wolt", source="hackerone",
                                  read_at="2026-12-23T10:00:00Z", reader="nour")
    assert by_agent["snapshot_id"] != by_human["snapshot_id"]


def test_a_token_is_never_stored_as_the_account():
    stored = snapshots.blob(TEXT)
    with pytest.raises(snapshots.SnapshotError):
        snapshots.snapshot(stored, program="wolt", source="hackerone",
                           read_at="2026-12-23T10:00:00Z", reader="agent",
                           account="Bearer abcdefghijklmnop")
    with pytest.raises(snapshots.SnapshotError):
        snapshots.snapshot(stored, program="wolt", source="hackerone",
                           read_at="2026-12-23T10:00:00Z", reader="agent",
                           account="x" * 80)


def test_a_label_is_kept_as_the_visibility_it_was_read_under():
    stored = snapshots.blob(TEXT)
    record = snapshots.snapshot(stored, program="wolt", source="hackerone",
                                read_at="2026-12-23T10:00:00Z", reader="agent",
                                visibility=snapshots.AUTHENTICATED, account="nour")
    assert record["visibility"] == "authenticated"
    assert record["account"] == "nour"


def test_a_half_read_scope_says_so():
    record = snapshots.scope_snapshot(
        [{"type": "exact", "value": "api.example.com"}], program="wolt",
        source="hackerone", read_at="2026-12-23T10:00:00Z", reader="agent",
        pages_read=1, complete=False)
    assert record["completeness"] == snapshots.PARTIAL
    assert snapshots.verify(record) == []


def test_a_snapshot_that_reads_a_blob_nobody_stored_is_caught():
    stored = snapshots.blob(TEXT)
    record = snapshots.snapshot(stored, program="wolt", source="hackerone",
                                read_at="2026-12-23T10:00:00Z", reader="agent")
    assert any("not stored" in problem for problem in snapshots.verify(record, {}))
    assert snapshots.verify(record, {stored["hash"]: stored}) == []
