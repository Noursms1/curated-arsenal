# -*- coding: utf-8 -*-
"""The verdict: three states, one route to not_supported, and every revision pinned.

Two sentences this file exists to keep true:

    cannot_determine is not a failure
    contradicted is the only route to not_supported
"""
from __future__ import annotations

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine.observation import canonical, claims, pins as pins_model  # noqa: E402

AT = "2026-12-23T18:00:00Z"


def pin_set(run_ids=()):
    return pins_model.collect(entry="coinbase",
                              evidence=pins_model.evidence_set(run_ids))


def completed_run(run_id="run_1"):
    return {"run_id": run_id, "status": "completed", "request_count": 1,
            "response": {"status": 200, "body_sha256": canonical.hash_bytes(b"x")}}


def refused_run(run_id="run_1"):
    return {"run_id": run_id, "status": "refused", "request_count": 0,
            "refusal": {"reason": "automation_not_stated"}}


def test_a_new_claim_is_cannot_determine_with_a_reason():
    record = claims.first("sub-1", pins=pin_set(), at=AT, engine_version="e1")
    assert record["state"] == claims.CANNOT_DETERMINE
    assert record["reason"] == "no_run"
    assert record["revision"] == 1
    assert claims.verify(record) == []


def test_cannot_determine_is_not_a_failure():
    record = claims.first("sub-1", pins=pin_set(), at=AT, engine_version="e1")
    assert claims.is_failure(record) is False


def test_an_observed_effect_moves_the_verdict_to_supported_by_that_run():
    previous = claims.first("sub-1", pins=pin_set(), at=AT, engine_version="e1")
    run = completed_run()
    record = claims.revise(previous, observation={"outcome": "observed", "claim": "reflected"},
                           run=run, pins=pin_set([run["run_id"]]), at=AT, engine_version="e1")
    assert record["state"] == claims.SUPPORTED
    assert record["link"]["run_id"] == run["run_id"]
    assert record["revision"] == 2
    assert record["previous"]["hash"] == previous["hash"]
    assert claims.verify(record) == []


def test_unsupported_needs_the_contradiction_itself():
    previous = claims.first("sub-1", pins=pin_set(), at=AT, engine_version="e1")
    with pytest.raises(claims.UnprovenContradiction):
        claims.revise(previous, observation={"outcome": "contradicted", "claim": "reflected"},
                      run=completed_run(), pins=pin_set(["run_1"]), at=AT, engine_version="e1")


def test_a_contradiction_is_the_only_route_to_unsupported():
    previous = claims.first("sub-1", pins=pin_set(), at=AT, engine_version="e1")
    record = claims.revise(
        previous,
        observation={"outcome": "contradicted", "claim": "reflected",
                     "contradiction": {"detail": "the parameter is not read at all",
                                       "run_id": "run_1"}},
        run=completed_run(), pins=pin_set(["run_1"]), at=AT, engine_version="e1")
    assert record["state"] == claims.NOT_SUPPORTED
    assert record["contradiction"]["detail"]


def test_a_refused_run_leaves_the_verdict_undetermined_and_names_why():
    previous = claims.first("sub-1", pins=pin_set(), at=AT, engine_version="e1")
    record = claims.revise(previous, observation={"outcome": "absent", "claim": "reflected"},
                           run=refused_run(), pins=pin_set(["run_1"]), at=AT, engine_version="e1")
    assert record["state"] == claims.CANNOT_DETERMINE
    assert record["reason"] == "run_refused"


def test_a_completed_run_that_observed_nothing_is_not_a_clean_target():
    previous = claims.first("sub-1", pins=pin_set(), at=AT, engine_version="e1")
    record = claims.revise(previous, observation={"outcome": "absent", "claim": "reflected"},
                           run=completed_run(), pins=pin_set(["run_1"]), at=AT, engine_version="e1")
    assert record["state"] == claims.CANNOT_DETERMINE
    assert record["reason"] == "observation_absent"


def test_a_verdict_without_an_evidence_set_pin_is_refused():
    pins = pin_set()
    pins["evidence_set"] = None
    with pytest.raises(claims.EvidenceMismatch):
        claims.revise(claims.first("sub-1", pins=pin_set(), at=AT, engine_version="e1"),
                      observation={"outcome": "observed", "claim": "x"},
                      run=completed_run(), pins=pins, at=AT, engine_version="e1")


def test_a_later_revision_links_the_one_before_it():
    previous = claims.first("sub-1", pins=pin_set(), at=AT, engine_version="e1")
    record = claims.revise(previous, observation={"outcome": "absent", "claim": "x"},
                           run=completed_run(), pins=pin_set(["run_1"]), at=AT, engine_version="e1")
    tampered = dict(record)
    tampered["previous"] = None
    assert any("links" in problem for problem in claims.verify(tampered))


def test_a_verdict_changed_after_the_fact_breaks_its_hash():
    record = claims.first("sub-1", pins=pin_set(), at=AT, engine_version="e1")
    record["state"] = claims.SUPPORTED
    assert any("hash" in problem for problem in claims.verify(record))
