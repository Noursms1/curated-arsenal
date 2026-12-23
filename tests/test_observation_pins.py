# -*- coding: utf-8 -*-
"""The pins: what a verdict stood on, and what moved when something changed."""
from __future__ import annotations

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.observation import canonical, pins  # noqa: E402


def test_every_pin_but_the_evidence_is_filled_from_the_repository():
    filled = pins.collect(entry="coinbase", evidence=pins.evidence_set())
    assert pins.missing(filled) == ["policy_blob", "policy_snapshot", "scope_snapshot"]
    assert canonical.is_digest(filled["profile_version"])
    assert canonical.is_digest(filled["rules_version"])
    assert canonical.is_digest(filled["class_library_version"])
    assert canonical.is_digest(filled["taxonomy_version"])
    assert canonical.is_digest(filled["scope_matcher"])
    assert canonical.is_digest(filled["engine_version"])


def test_a_record_that_cannot_say_what_it_stood_on_is_refused():
    with pytest.raises(pins.PinIncomplete) as refused:
        pins.require(pins.collect(entry="coinbase", evidence=pins.evidence_set()))
    assert "policy_blob" in str(refused.value)


def test_editing_the_profile_moves_its_pin(tmp_path):
    source = json.load(open(os.path.join(ROOT, "config", "program_profiles.json")))
    before = pins.profile_version("coinbase", path=os.path.join(ROOT, "config",
                                                                "program_profiles.json"))
    source["programs"]["coinbase"]["automation"]["state"] = "allowed"
    edited = tmp_path / "profiles.json"
    edited.write_text(json.dumps(source), encoding="utf-8")
    after = pins.profile_version("coinbase", path=str(edited))
    assert before and after and before != after


def test_the_diff_names_which_pin_moved():
    before = pins.collect(entry="coinbase", evidence=pins.evidence_set(["run_1"]))
    after = pins.collect(entry="coinbase", evidence=pins.evidence_set(["run_1", "run_2"]))
    moved = pins.diff(before, after)
    assert set(moved) == {"evidence_set"}
    assert moved["evidence_set"]["before"] != moved["evidence_set"]["after"]


def test_the_evidence_set_changes_with_the_runs_it_covers():
    assert pins.evidence_set(["run_1"]) != pins.evidence_set(["run_1", "run_2"])
    assert pins.evidence_set(["run_2", "run_1"]) == pins.evidence_set(["run_1", "run_2"])


def test_a_program_with_no_profile_has_no_profile_pin():
    assert pins.profile_version("no-such-program") is None
