# -*- coding: utf-8 -*-
"""The audit chain: a sequence, a canonical payload, and an anchor worth the name.

A chain of hashes alone proves that nobody edited a record *carelessly*. Whoever
can write the database can recompute the chain, so the tests below rebuild a
tampered chain perfectly and then show what still catches it.
"""
from __future__ import annotations

import copy
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.observation import canonical, chain  # noqa: E402

KEY = b"a-key-that-lives-outside-the-database"


def built(key=KEY):
    entries = []
    chain.append(entries, {"run_id": "run_1", "verdict": "cannot_determine"}, at="t1", key=key)
    chain.append(entries, {"run_id": "run_1", "verdict": "supported"}, at="t2", key=key)
    chain.append(entries, {"run_id": "run_2", "verdict": "cannot_determine"}, at="t3", key=key)
    return entries


def test_a_signed_chain_verifies():
    assert chain.verify(built(), key=KEY) == []


def test_a_chain_with_no_key_says_it_is_not_anchored():
    problems = chain.verify(built(key=None))
    assert problems and all("unanchored" in problem for problem in problems)


def test_an_entry_carries_its_position_and_links_the_one_before_it():
    entries = built()
    assert [entry["seq"] for entry in entries] == [1, 2, 3]
    assert entries[0]["prev"] == chain.GENESIS
    assert entries[1]["prev"] == entries[0]["hash"]


def test_an_edited_payload_breaks_the_chain():
    entries = built()
    entries[1]["payload"]["verdict"] = "not_supported"
    assert any("payload hash" in problem for problem in chain.verify(entries, key=KEY))


def test_a_removed_entry_is_a_gap_rather_than_a_shorter_story():
    entries = built()
    del entries[1]
    problems = chain.verify(entries, key=KEY)
    assert any("gap" in problem for problem in problems)


def test_a_chain_rebuilt_by_whoever_edits_the_database_is_caught_by_the_anchor(tmp_path):
    """The point of the anchor: a self-consistent forgery still fails the signature."""
    entries = built()
    entries[1]["payload"]["verdict"] = "not_supported"
    # Rebuild every hash the way someone with write access would.
    previous = chain.GENESIS
    for index, entry in enumerate(entries, start=1):
        entry["seq"] = index
        entry["prev"] = previous
        entry["payload_hash"] = canonical.digest(entry["payload"])
        entry["hash"] = canonical.digest({"seq": entry["seq"],
                                          "payload_hash": entry["payload_hash"],
                                          "prev": entry["prev"], "at": entry["at"]})
        previous = entry["hash"]
    assert any("anchor" in problem for problem in chain.verify(entries, key=KEY))

    anchor_path = tmp_path / "anchor.json"
    genuine = built()
    chain.anchor_file(genuine, str(anchor_path), key=KEY)
    assert chain.verify_anchor(entries, str(anchor_path), key=KEY)
    assert chain.verify_anchor(genuine, str(anchor_path), key=KEY) == []
