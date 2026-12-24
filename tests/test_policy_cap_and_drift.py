# -*- coding: utf-8 -*-
"""The cap that was too small, and the version signal that says a reading is stale.

Two claims: a policy longer than 20,000 characters is read rather than cut, because 25 of
the 427 open programs published one; and a verdict is true for one policy version, so the
platform's own version list is the formal way to know it moved.
"""
from __future__ import annotations

from engine import hackerone_api, policy_read

# the longest policy seen on 24 Dec 2026: 30 programs over 20,000 across the 592 the
# account can see, the longest being `files` at 77,215
LONGEST_SEEN = 77215


def test_the_cap_clears_the_longest_policy_seen_with_headroom():
    assert hackerone_api.POLICY_LIMIT > LONGEST_SEEN, hackerone_api.POLICY_LIMIT
    # about 1.7x headroom: sized to what has been seen plus room to grow, not to a
    # number chosen for its shape
    assert hackerone_api.POLICY_LIMIT >= 1.5 * LONGEST_SEEN, hackerone_api.POLICY_LIMIT
    assert hackerone_api.POLICY_LIMIT < 4 * LONGEST_SEEN


def test_a_sentence_past_the_old_cap_is_read_now():
    """The defect in one sentence: a permission after character 20,000 read as silence."""
    filler = "This paragraph is about the programme and its history. " * 500  # ~27,500
    sentence = "Automated scanning is welcome. Stay under 5 requests per second."
    text = filler + sentence
    assert len(filler) > 20000

    cut = policy_read.PolicyRead(program="acme", text=text[:20000], truncated=True)
    assert cut.verdict("automated")["status"] != "allowed"

    whole = policy_read.PolicyRead(program="acme", text=text,
                                   truncated=len(text) > hackerone_api.POLICY_LIMIT)
    assert whole.card()["truncated"] is False
    assert whole.verdict("automated")["status"] == "allowed"


def test_a_policy_over_the_cap_still_says_it_was_cut():
    text = "A working proof of concept is required. " * 6000      # ~228,000 characters
    assert len(text) > hackerone_api.POLICY_LIMIT
    cut = text[:hackerone_api.POLICY_LIMIT]
    reader = policy_read.PolicyRead(program="acme", text=cut, truncated=True)
    assert reader.card()["truncated"] is True


STORED = {"kind": policy_read.VERSION_POLICY, "id": "v1",
          "created_at": "2026-12-22T15:27:00Z", "sha256": "a"}


def test_a_new_version_id_makes_a_stored_verdict_stale():
    current = dict(STORED, id="v2", created_at="2026-12-22T15:35:00Z")
    moved = policy_read.drift(STORED, current)
    assert moved["stale"] is True and moved["reason"] == "a new policy version", moved


def test_a_moved_created_at_under_the_same_id_is_stale_too():
    current = dict(STORED, created_at="2026-12-22T15:35:00Z")
    moved = policy_read.drift(STORED, current)
    assert moved["stale"] is True, moved
    assert moved["reason"] == "the same version with a moved created_at", moved


def test_the_same_version_is_not_stale():
    assert policy_read.drift(STORED, dict(STORED))["stale"] is False


def test_without_a_version_list_the_hash_is_the_signal():
    stored = {"kind": policy_read.VERSION_HASH, "id": None, "created_at": None, "sha256": "a"}
    assert policy_read.drift(stored, dict(stored))["stale"] is False
    changed = dict(stored, sha256="b")
    moved = policy_read.drift(stored, changed)
    assert moved["stale"] is True and moved["reason"] == "the policy text changed", moved


def test_a_version_with_nothing_to_compare_reads_stale():
    moved = policy_read.drift({"kind": "unknown"}, {"kind": "unknown"})
    assert moved["stale"] is True, moved
    assert "no id and no hash" in moved["reason"], moved
