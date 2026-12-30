# -*- coding: utf-8 -*-
"""A claim record says where it failed, and its words stay the claim's own.

The state answers "does the evidence support the claim". It cannot answer "where did the
chain break", and three different results collapse into `cannot_determine` without a
second field: the run never reached the target, the run happened and the thing is not
there, and the evidence arrived and was read wrongly. This file holds that field, and it
holds the boundary: a claim record carries `state` and `place`, never `verdict`,
`confirmed` or `not_confirmed`.
"""
from __future__ import annotations

import pytest

from engine.observation import canonical, claims, reasons


DIGEST = "sha256:" + "a" * 64
LINK_DIGEST = "sha256:" + "b" * 64


def _pins(evidence=DIGEST):
    return {"evidence_set": evidence}


def _record(state, reason=None, *, place=None, pins=None):
    """A sealed record in the shape `revise()` produces, for the verifier to judge."""
    record = {
        "schema": claims.SCHEMA,
        "record_type": claims.RECORD_CLAIM,
        "submission_id": "sub-1",
        "revision": 1,
        "state": state,
        "reason": reason,
        "place": place,
        "sentence": reasons.sentence(reason) if reason else None,
        "claim": None,
        "detail": None,
        "link": {"run_id": "run-1", "evidence_set_hash": LINK_DIGEST},
        "contradiction": {"detail": "the exchange contradicted it"} if state == claims.NOT_SUPPORTED else None,
        "admissibility": None,
        "pins": pins or _pins(),
        "engine_version": "test",
        "decided_at": "2026-12-30T08:00:00Z",
        "previous": None,
    }
    return claims._seal(record)


def test_the_first_revision_carries_the_place_it_failed():
    record = claims.first("sub-1", pins=_pins(), at="2026-12-30T08:00:00Z",
                          engine_version="test")
    assert record["place"] == claims.PLACE_ARRIVAL
    assert record["state"] == claims.CANNOT_DETERMINE
    assert claims.verify(record) == []


def test_a_supported_claim_carries_no_failure():
    record = _record(claims.SUPPORTED, place=claims.PLACE_NONE)
    assert claims.verify(record) == []


def test_a_contradicted_claim_failed_at_the_event():
    record = _record(claims.NOT_SUPPORTED, place=claims.PLACE_EVENT)
    assert claims.verify(record) == []


def test_a_run_that_never_arrived_is_placed_at_arrival():
    record = _record(claims.CANNOT_DETERMINE, "run_refused", place=claims.PLACE_ARRIVAL)
    assert claims.verify(record) == []
    assert "arrival" in claims.quote(record)


def test_an_observation_that_did_not_appear_is_placed_at_the_event():
    record = _record(claims.CANNOT_DETERMINE, "observation_absent", place=claims.PLACE_EVENT)
    assert claims.verify(record) == []


def test_evidence_read_wrongly_is_placed_at_understanding():
    record = _record(claims.CANNOT_DETERMINE, "control_matched",
                     place=claims.PLACE_UNDERSTANDING)
    assert claims.verify(record) == []


def test_a_record_with_no_place_is_refused():
    record = _record(claims.CANNOT_DETERMINE, "no_run", place=None)
    problems = claims.verify(record)
    assert any("where it failed" in problem for problem in problems), problems


def test_a_place_that_does_not_fit_the_reason_is_refused():
    record = _record(claims.CANNOT_DETERMINE, "no_run", place=claims.PLACE_UNDERSTANDING)
    problems = claims.verify(record)
    assert any("does not fit" in problem for problem in problems), problems


def test_a_supported_claim_cannot_carry_a_failure():
    record = _record(claims.SUPPORTED, place=claims.PLACE_ARRIVAL)
    assert any("does not fit" in problem for problem in claims.verify(record))


def test_every_named_reason_has_a_place():
    """The table is closed the same way the reason table is: no reason without a place."""
    assert set(claims.PLACE_FOR_REASON) == set(reasons.NAMES)
    for name in reasons.NAMES:
        assert claims.place_for(claims.CANNOT_DETERMINE, name) in claims.PLACES


def test_a_reason_outside_the_table_is_refused_rather_than_defaulted():
    with pytest.raises(claims.VerdictError):
        claims.place_for(claims.CANNOT_DETERMINE, "a_reason_nobody_named")


def test_the_record_carries_the_claim_words_and_never_the_vulnerability_ones():
    record = claims.first("sub-1", pins=_pins(), at="2026-12-30T08:00:00Z",
                          engine_version="test")
    assert record["state"] in claims.STATES
    assert "verdict" not in record
    assert record["state"] not in ("confirmed", "not_confirmed")


def test_the_place_is_covered_by_the_record_hash():
    record = _record(claims.CANNOT_DETERMINE, "no_run", place=claims.PLACE_ARRIVAL)
    edited = dict(record, place=claims.PLACE_EVENT)
    assert canonical.digest({k: v for k, v in edited.items() if k != "hash"}) != record["hash"]
    assert any("hash" in problem for problem in claims.verify(edited))


def test_a_revision_records_the_place_its_own_outcome_produced():
    previous = claims.first("sub-1", pins=_pins(), at="2026-12-30T08:00:00Z",
                            engine_version="test")
    refused = claims.revise(
        previous,
        observation={"outcome": claims.ABSENT, "reason": "run_refused"},
        run={"run_id": "run-1", "status": "refused"},
        pins=_pins(), at="2026-12-30T08:00:00Z", engine_version="test")
    assert refused["place"] == claims.PLACE_ARRIVAL
    assert refused["reason"] == "run_refused"
    assert claims.verify(refused) == []


# ------------------------------ the kind of record, and the records written before it


def test_a_claim_record_says_it_is_one():
    record = claims.first("sub-1", pins=_pins(), at="2026-12-30T08:00:00Z",
                          engine_version="test")
    assert record["record_type"] == claims.RECORD_CLAIM
    assert claims.verify(record) == []


def test_a_record_that_calls_itself_a_vulnerability_is_refused():
    record = claims.first("sub-1", pins=_pins(), at="2026-12-30T08:00:00Z",
                          engine_version="test")
    record["record_type"] = "vulnerability"
    record = claims._seal(record)
    assert any("claim record" in problem for problem in claims.verify(record))


def test_an_old_record_with_no_place_reads_as_unknown_not_as_no_failure():
    """A record written before the field existed did not say nothing failed."""
    record = claims.first("sub-1", pins=_pins(), at="2026-12-30T08:00:00Z",
                          engine_version="test")
    del record["place"]
    record = claims._seal(record)
    assert claims.place_of(record) == claims.PLACE_UNKNOWN
    assert claims.place_of(record) != claims.PLACE_NONE
    assert "place unknown" in claims.quote(record)
    assert any("place is unknown" in problem for problem in claims.verify(record))


def test_an_unknown_row_is_not_counted_under_no_failure():
    good = _record(claims.SUPPORTED, place=claims.PLACE_NONE)
    legacy = claims.first("sub-1", pins=_pins(), at="2026-12-30T08:00:00Z",
                          engine_version="test")
    del legacy["place"]
    legacy = claims._seal(legacy)
    counted = claims.tally([good, legacy])
    assert counted["none"] == 1
    assert counted["unknown"] == 1
    assert counted["counted"] == 1 and counted["total"] == 2
    assert claims.PLACE_UNKNOWN not in claims.PLACES


def test_a_claim_word_is_the_only_word_this_record_may_carry():
    record = _record(claims.SUPPORTED, place=claims.PLACE_NONE)
    assert record["state"] in claims.STATES
    record["state"] = "confirmed"
    record = claims._seal(record)
    assert any("not one of" in problem for problem in claims.verify(record))


def test_a_record_carrying_the_old_token_is_refused_rather_than_read_as_the_new_one():
    """The old value's fate, decided: refused by name, not silently re-read."""
    record = _record(claims.NOT_SUPPORTED, place=claims.PLACE_EVENT)
    assert claims.verify(record) == []
    record["state"] = claims.LEGACY_UNSUPPORTED
    record = claims._seal(record)
    problems = claims.verify(record)
    assert any("old name" in problem and "not_supported" in problem for problem in problems), problems
    assert record["state"] not in claims.STATES


def test_the_canonical_token_is_the_only_one_a_record_may_carry():
    assert claims.STATES == (claims.CANNOT_DETERMINE, claims.SUPPORTED, claims.NOT_SUPPORTED)
    assert "unsupported" not in claims.STATES
