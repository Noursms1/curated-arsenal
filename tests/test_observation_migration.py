# -*- coding: utf-8 -*-
"""A record written under the old token can be migrated, and it says so afterwards.

Refusing the old token on the read path protects the vocabulary. It would also strand every
record written before the rename, so the migration is explicit and one record at a time, and
the record carries its origin afterwards: the token it was written with, the hash it had, the
fields the migration supplied, and the fields it deliberately did not. These tests hold that
the provenance is on the record, inside the hash, that the migration adds no evidence of its
own, and that a place the record never had stays absent with its reason rather than being
derived from the state.
"""
from __future__ import annotations

import pytest

from engine.observation import canonical, claims, migrate as migration


DIGEST = "sha256:" + "a" * 64
LINK_DIGEST = "sha256:" + "b" * 64
AT = "2026-12-30T10:00:00Z"


def _old_record(*, place=None, record_type=None, contradiction=True, link=True):
    """A record as the model wrote it before the rename: the old token, sealed."""
    record = {
        "schema": claims.SCHEMA,
        "submission_id": "sub-1",
        "revision": 1,
        "state": claims.LEGACY_UNSUPPORTED,
        "reason": None,
        "sentence": None,
        "claim": None,
        "detail": None,
        "link": {"run_id": "run-1", "evidence_set_hash": LINK_DIGEST} if link else None,
        "contradiction": {"detail": "the exchange contradicted it"} if contradiction else None,
        "admissibility": None,
        "pins": {"evidence_set": DIGEST},
        "engine_version": "test",
        "decided_at": "2026-12-29T08:00:00Z",
        "previous": None,
    }
    if place is not None:
        record["place"] = place
    if record_type is not None:
        record["record_type"] = record_type
    return claims.seal(record)


def test_an_old_record_is_rewritten_onto_the_new_token():
    old = _old_record()
    result = migration.migrate(old, at=AT)
    record = result["record"]
    assert record["state"] == claims.NOT_SUPPORTED
    assert record["state"] in claims.STATES
    assert result["problems"] == []


def test_the_migrated_record_carries_the_token_it_was_written_with():
    record = migration.migrate(_old_record(), at=AT)["record"]
    block = record[claims.MIGRATED]
    assert block["from_state"] == "unsupported"
    assert block["at"] == AT
    assert block["by"] == migration.BY
    # Not merely present: the block is part of what the record's hash covers.
    assert record["hash"] == claims.digest_of(record)


def test_the_origin_hash_is_the_hash_the_record_had_before_it_was_rewritten():
    old = _old_record()
    record = migration.migrate(old, at=AT)["record"]
    assert record[claims.MIGRATED]["original_hash"] == old["hash"]
    assert old["hash"] == claims.digest_of(old)
    # The rewrite changed the record, so the hash that covers it changed with it.
    assert record["hash"] != old["hash"]


def test_the_migration_names_the_field_it_supplied():
    record = migration.migrate(_old_record(), at=AT)["record"]
    assert record[claims.MIGRATED]["filled"] == ["record_type"]
    assert record["record_type"] == claims.RECORD_CLAIM


def test_the_place_is_left_absent_and_never_derived_from_the_state():
    result = migration.migrate(_old_record(), at=AT)
    record = result["record"]
    assert "place" not in record
    assert claims.place_of(record) == claims.PLACE_UNKNOWN
    assert list(result["absent"]) == ["place"]
    assert "not derived from the state" in result["absent"]["place"]
    assert record[claims.MIGRATED]["absent"] == result["absent"]


def test_the_absence_is_reported_as_incomplete_and_not_as_a_defect():
    result = migration.migrate(_old_record(), at=AT)
    assert result["problems"] == []
    assert [item["field"] for item in result["incomplete"]] == ["place"]
    assert result["incomplete"][0]["problem"] == claims.PLACE_ABSENT
    assert "not derived" in result["incomplete"][0]["reason"]
    # The record itself still says it is incomplete: nothing here is read as a clean place.
    assert claims.PLACE_ABSENT in claims.verify(result["record"])


def test_a_field_the_record_already_carried_is_not_claimed_by_the_migration():
    old = _old_record(place=claims.PLACE_EVENT, record_type=claims.RECORD_CLAIM)
    record = migration.migrate(old, at=AT)["record"]
    assert record[claims.MIGRATED]["filled"] == []
    assert record[claims.MIGRATED]["absent"] == {}
    assert record["place"] == claims.PLACE_EVENT


def test_editing_the_migration_block_breaks_the_hash():
    record = migration.migrate(_old_record(), at=AT)["record"]
    record[claims.MIGRATED]["from_state"] = "not_confirmed"
    problems = claims.verify(record)
    assert "the record's hash does not cover its contents" in problems
    assert any("the token the record was written with" in problem for problem in problems)


def test_a_migration_that_names_another_origin_is_refused():
    record = migration.migrate(_old_record(), at=AT)["record"]
    record[claims.MIGRATED]["from_state"] = "not_confirmed"
    record["hash"] = claims.digest_of(record)
    problems = claims.verify(record)
    assert problems == [
        claims.PLACE_ABSENT,
        "a migration records the token the record was written with ('unsupported'); "
        "this one says 'not_confirmed'",
    ]


def test_a_migration_without_the_old_hash_is_refused():
    record = migration.migrate(_old_record(), at=AT)["record"]
    record[claims.MIGRATED]["original_hash"] = None
    record["hash"] = claims.digest_of(record)
    assert claims.verify(record) == [
        claims.PLACE_ABSENT,
        "the migration keeps the hash the record had before it was rewritten",
    ]


def test_only_the_old_token_is_migrated():
    record = _old_record()
    record["state"] = claims.SUPPORTED
    record["place"] = claims.PLACE_NONE
    sealed = claims.seal({key: value for key, value in record.items() if key != "hash"})
    with pytest.raises(migration.MigrationRefused) as refused:
        migration.migrate(sealed, at=AT)
    assert "there is nothing here to migrate" in str(refused.value)


def test_a_record_is_not_migrated_twice():
    once = migration.migrate(_old_record(), at=AT)["record"]
    with pytest.raises(migration.MigrationRefused) as refused:
        migration.migrate(once, at="2026-12-31T10:00:00Z")
    message = str(refused.value)
    assert "already migrated from 'unsupported'" in message
    assert AT in message


def test_a_record_that_was_already_changed_is_not_given_a_migration_provenance():
    old = _old_record()
    old["detail"] = "changed after it was sealed"
    with pytest.raises(migration.MigrationRefused) as refused:
        migration.migrate(old, at=AT)
    assert "would hand a record that was already changed the provenance" in str(refused.value)


def test_a_record_under_another_schema_is_not_read_in_part():
    old = _old_record()
    old["schema"] = "arsenal-verdict/0"
    sealed = claims.seal({key: value for key, value in old.items() if key != "hash"})
    with pytest.raises(migration.MigrationRefused) as refused:
        migration.migrate(sealed, at=AT)
    assert "not read in part" in str(refused.value)


def test_the_migration_does_not_invent_the_contradiction_it_does_not_have():
    result = migration.migrate(_old_record(contradiction=False, link=False), at=AT)
    record = result["record"]
    assert record["contradiction"] is None
    assert record["link"] is None
    assert result["problems"] == [
        "not_supported carries the contradiction it rests on",
        "not_supported names the run that decided it",
        "not_supported pins the evidence set it judged",
    ]


def test_a_migration_cannot_supply_and_leave_one_field_absent():
    record = migration.migrate(_old_record(), at=AT)["record"]
    record[claims.MIGRATED]["filled"] = ["record_type", "place"]
    record[claims.MIGRATED]["absent"] = {"place": "it never said where it failed"}
    record["hash"] = claims.digest_of(record)
    assert ("the field 'place' is both supplied and left absent by the migration"
            in claims.verify(record))


def test_a_migration_cannot_call_a_field_absent_when_the_record_carries_it():
    record = migration.migrate(_old_record(place=claims.PLACE_EVENT), at=AT)["record"]
    record[claims.MIGRATED]["absent"] = {"place": "it never said where it failed"}
    record["hash"] = claims.digest_of(record)
    assert ("the migration says it left 'place' absent, and the record carries it"
            in claims.verify(record))


def test_a_migration_that_claims_to_supply_a_field_it_did_not_is_refused():
    record = migration.migrate(_old_record(), at=AT)["record"]
    record[claims.MIGRATED]["filled"] = ["record_type", "detail"]
    record["hash"] = claims.digest_of(record)
    assert ("the migration says it supplied 'detail', and the record does not carry it"
            in claims.verify(record))


def test_a_place_the_new_state_does_not_allow_is_kept_and_reported():
    result = migration.migrate(_old_record(place=claims.PLACE_ARRIVAL), at=AT)
    assert result["record"]["place"] == claims.PLACE_ARRIVAL
    assert result["problems"] == [
        "the place 'arrival' does not fit not_supported (None): the reason puts it at 'event'"
    ]


def test_every_outcome_is_counted_beside_the_total():
    records = [
        _old_record(),
        _old_record(),
        _old_record(contradiction=False, link=False),
        _old_record(record_type=claims.RECORD_CLAIM, place=claims.PLACE_EVENT),
    ]
    records[1]["state"] = claims.SUPPORTED
    records[1] = claims.seal({k: v for k, v in records[1].items() if k != "hash"})
    report = migration.migrate_all(records, at=AT)
    assert report["total"] == 4
    assert report["migrated"] == 3
    assert report["complete"] == 1
    assert report["incomplete"] == 1
    assert report["unverifiable"] == 1
    assert len(report["refused"]) == 1
    assert report["refused"][0]["index"] == 1
    assert "there is nothing here to migrate" in report["refused"][0]["why"]
    assert report["migrated"] + len(report["refused"]) == report["total"]
    assert (report["complete"] + report["incomplete"] + report["unverifiable"]
            == report["migrated"])
    assert report["records"][1][claims.MIGRATED]["from_state"] == "unsupported"
    assert all(canonical.is_digest(record["hash"]) for record in report["records"])
