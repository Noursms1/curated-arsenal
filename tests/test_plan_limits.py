# -*- coding: utf-8 -*-
"""The numbers behind a key: declared, never null, migrated, and written down.

The defect these tests hold: the free plan declared a null ceiling, so a free key had
no published limit at all. Null has no defined meaning, so every path that would write
one now refuses, every plan and the fallback declare three positive integers, and the
keys that were on the null plan are converted to an explicit 10 with the conversion
recorded in the event list.
"""
from __future__ import annotations

import datetime
import json

import pytest

from conftest import BASE_DIR, TEST_KEY

from engine import limits
from engine.access import AccessControl, FileStateStore
from engine.plans import PlanCatalogue


def tomorrow() -> str:
    return (datetime.datetime.now(datetime.timezone.utc).date()
            + datetime.timedelta(days=1)).isoformat()


# ---------------------------------------------------------------- the file
def test_every_shipped_plan_declares_three_positive_numbers():
    catalogue = PlanCatalogue(base_dir=BASE_DIR)
    assert catalogue.load_error is None
    for plan in catalogue.plans:
        for name in limits.FIELDS:
            assert isinstance(plan[name], int) and plan[name] >= 1, (plan["id"], name)
    assert catalogue.numbers_for("free") == {"rate_limit_per_minute": 10,
                                             "daily_quota": 100, "max_concurrency": 1}
    assert catalogue.numbers_for("pro") == {"rate_limit_per_minute": 60,
                                            "daily_quota": 1000, "max_concurrency": 3}
    assert catalogue.numbers_for("team") == {"rate_limit_per_minute": 120,
                                             "daily_quota": 5000, "max_concurrency": 5}


def test_a_plan_with_a_null_ceiling_is_refused_when_the_file_is_read(tmp_path):
    """Null is not "no limit" and not a hidden default: the file is refused."""
    path = tmp_path / "plans.json"
    path.write_text(json.dumps({"version": 1, "default": "free", "plans": [
        {"id": "free", "label": "Free", "rate_limit_per_minute": None,
         "daily_quota": 100, "max_concurrency": 1},
    ]}), encoding="utf-8")
    catalogue = PlanCatalogue(str(path))
    assert catalogue.load_error
    assert "null" in catalogue.load_error
    # The refusal does not lock anyone out: the fallback declares the free numbers.
    assert catalogue.numbers_for("free") == limits.FALLBACK_NUMBERS


def test_a_null_quota_or_concurrency_is_refused_the_same_way(tmp_path):
    for field in ("daily_quota", "max_concurrency"):
        path = tmp_path / ("plans-%s.json" % field)
        plan = {"id": "free", "label": "Free", "rate_limit_per_minute": 10,
                "daily_quota": 100, "max_concurrency": 1}
        plan[field] = None
        path.write_text(json.dumps({"version": 1, "default": "free", "plans": [plan]}),
                        encoding="utf-8")
        catalogue = PlanCatalogue(str(path))
        assert catalogue.load_error, field
        assert field in catalogue.load_error


def test_a_zero_or_negative_ceiling_is_refused(tmp_path):
    path = tmp_path / "plans.json"
    path.write_text(json.dumps({"version": 1, "default": "free", "plans": [
        {"id": "free", "label": "Free", "rate_limit_per_minute": 0,
         "daily_quota": 100, "max_concurrency": 1},
    ]}), encoding="utf-8")
    catalogue = PlanCatalogue(str(path))
    assert catalogue.load_error
    assert "at least 1" in catalogue.load_error


def test_a_broken_file_falls_back_to_numbers_not_to_null(tmp_path):
    path = tmp_path / "plans.json"
    path.write_text("{not json", encoding="utf-8")
    catalogue = PlanCatalogue(str(path))
    assert catalogue.load_error
    assert catalogue.numbers_for("free") == limits.FALLBACK_NUMBERS


def test_positive_int_refuses_every_shape_of_unset():
    for value in (None, True, False, 0, -3, "many", "1.5"):
        with pytest.raises(limits.LimitError):
            limits.positive_int(value, "daily_quota")
    assert limits.positive_int("12", "daily_quota") == 12


# ---------------------------------------------------------------- the clock
def test_the_quota_day_is_utc_and_the_reset_is_midnight_utc():
    moment = datetime.datetime(2026, 12, 23, 23, 30, tzinfo=datetime.timezone.utc)
    assert limits.quota_day(moment) == "2026-12-23"
    reset = limits.quota_reset(moment)
    assert limits.format_utc(reset) == "2026-12-24T00:00:00.000Z"
    assert limits.seconds_until(reset, now=moment) == 1800


def test_seconds_until_rounds_up_so_a_promised_time_is_never_early():
    now = datetime.datetime(2026, 12, 23, 23, 0, 0, 500000, tzinfo=datetime.timezone.utc)
    target = datetime.datetime(2026, 12, 24, 0, 0, 0, tzinfo=datetime.timezone.utc)
    assert limits.seconds_until(target, now=now) == 3600


# ---------------------------------------------------------------- exceptions
def test_an_exception_needs_three_numbers_a_reason_and_an_end_date(access):
    complete = {"rate_limit_per_minute": 50, "daily_quota": 500, "max_concurrency": 2,
                "reason": "a benchmark this week needs a higher ceiling",
                "expires_at": tomorrow()}
    for field in limits.FIELDS:
        partial = dict(complete)
        partial[field] = None
        with pytest.raises(limits.LimitError) as denied:
            limits.validate_exception(partial)
        assert field in str(denied.value)
    with pytest.raises(limits.LimitError):
        limits.validate_exception(dict(complete, reason="busy"))
    with pytest.raises(limits.LimitError):
        limits.validate_exception(dict(complete, expires_at=None))
    with pytest.raises(limits.LimitError):
        limits.validate_exception(dict(complete, expires_at="2020-01-01"))


def test_an_exception_applies_until_its_end_date_and_then_stops(access):
    access.set_limits("test-caller", {"rate_limit_per_minute": 50, "daily_quota": 500,
                                      "max_concurrency": 2,
                                      "reason": "a benchmark this week needs it",
                                      "expires_at": tomorrow()})
    caller = access.authenticate(TEST_KEY)
    numbers = access.limits_for(caller)
    assert numbers["source"] == "exception"
    assert numbers["rate_limit_per_minute"] == 50
    assert numbers["expires_at"] == tomorrow()

    later = (datetime.datetime.now(datetime.timezone.utc)
             + datetime.timedelta(days=3))
    expired = access.limits_for(caller, now=later)
    assert expired["source"] == "plan"
    assert expired["rate_limit_per_minute"] == 10
    assert expired["exception_expired"] is True


def test_a_null_exception_is_refused_over_the_route(access_client, admin_headers):
    response = access_client.post(
        "/api/admin/callers/test-caller/limits", headers=admin_headers,
        json={"rate_limit_per_minute": None, "daily_quota": 500, "max_concurrency": 2,
              "reason": "no ceiling at all, please", "expires_at": tomorrow()},
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "invalid_limits"


def test_a_granted_exception_is_in_the_event_list(access_client, admin_headers):
    access_client.post(
        "/api/admin/callers/test-caller/limits", headers=admin_headers,
        json={"rate_limit_per_minute": 50, "daily_quota": 500, "max_concurrency": 2,
              "reason": "a benchmark this week needs it", "expires_at": tomorrow()},
    )
    events = access_client.get("/api/admin/events", headers=admin_headers).get_json()[
        "result"]["events"]
    granted = [event for event in events if event["action"] == "exception_granted"]
    assert granted
    assert granted[0]["after"]["rate_limit_per_minute"] == 50
    assert granted[0]["before"] is None
    assert "benchmark" in granted[0]["reason"]


# ---------------------------------------------------------------- migration
def _state_with_a_null_ceiling(tmp_path):
    """A state document as an older build wrote it: a free caller, a null ceiling."""
    path = tmp_path / "legacy-state.json"
    path.write_text(json.dumps({
        "version": 2,
        "callers": [{
            "id": "cal_legacy", "label": "legacy-key",
            "sha256": "a" * 64, "plan": "free", "status": "active",
            "created_at": "2026-12-15T12:00:00.000Z", "origin": "state",
            "rate_limit_per_minute": None,
        }],
        "requests": [],
        "revoked_digests": [],
    }), encoding="utf-8")
    return path


def test_a_null_ceiling_is_migrated_to_ten_and_the_change_is_recorded(tmp_path, key_store):
    path = _state_with_a_null_ceiling(tmp_path)
    access = AccessControl(
        plans=PlanCatalogue(base_dir=BASE_DIR),
        store_factory=lambda: FileStateStore(str(path)),
        key_store_factory=lambda: key_store,
        base_dir=BASE_DIR,
    )
    result = access.migrate_null_limits()
    assert result["count"] == 1
    change = result["changed"][0]
    assert change["caller"] == "legacy-key"
    assert change["before"] == {"rate_limit_per_minute": None, "daily_quota": None,
                                "max_concurrency": None}
    assert change["after"] == {"rate_limit_per_minute": 10, "daily_quota": 100,
                               "max_concurrency": 1}

    events = access.events()
    migrated = [event for event in events if event["action"] == "limits_declared"]
    assert len(migrated) == 1
    assert migrated[0]["before"]["rate_limit_per_minute"] is None
    assert migrated[0]["after"]["rate_limit_per_minute"] == 10
    assert "null" in migrated[0]["reason"]
    assert migrated[0]["actor"] == "system"

    # The number is in force, not just recorded.
    caller = access._caller_from(
        [record for record in access._state()["callers"] if record["id"] == "cal_legacy"][0],
        None,
    )
    assert access.limits_for(caller)["rate_limit_per_minute"] == 10


def test_a_free_key_with_no_numbers_at_all_is_migrated(tmp_path, key_store):
    """A caller on the plan that shipped a null: it had no number, so it gets one."""
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"version": 2, "callers": [{
        "id": "cal_plain", "label": "plain", "sha256": "b" * 64, "plan": "free",
        "status": "active", "created_at": "2026-12-15T12:00:00.000Z", "origin": "state",
    }], "requests": []}), encoding="utf-8")
    access = AccessControl(
        plans=PlanCatalogue(base_dir=BASE_DIR),
        store_factory=lambda: FileStateStore(str(path)),
        key_store_factory=lambda: key_store,
        base_dir=BASE_DIR,
    )
    assert access.migrate_null_limits()["count"] == 1
    caller = access._caller_from(
        [record for record in access._state()["callers"] if record["id"] == "cal_plain"][0],
        None)
    assert access.limits_for(caller)["source"] == "declared"
    assert access.limits_for(caller)["daily_quota"] == 100


def test_a_second_migration_converts_nothing_and_writes_nothing(tmp_path, key_store):
    path = _state_with_a_null_ceiling(tmp_path)
    access = AccessControl(
        plans=PlanCatalogue(base_dir=BASE_DIR),
        store_factory=lambda: FileStateStore(str(path)),
        key_store_factory=lambda: key_store,
        base_dir=BASE_DIR,
    )
    first = access.migrate_null_limits()
    before = len(access.events())
    second = access.migrate_null_limits()
    assert first["count"] == 1
    assert second["count"] == 0
    assert len(access.events()) == before


def test_a_pro_key_with_a_null_is_migrated_to_the_pro_numbers(tmp_path, key_store):
    """The conversion is the plan's numbers, not a flat 10 for everyone."""
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"version": 2, "callers": [{
        "id": "cal_pro", "label": "pro-key", "sha256": "c" * 64, "plan": "pro",
        "status": "active", "created_at": "2026-12-15T12:00:00.000Z", "origin": "state",
        "rate_limit_per_minute": None,
    }], "requests": []}), encoding="utf-8")
    access = AccessControl(
        plans=PlanCatalogue(base_dir=BASE_DIR),
        store_factory=lambda: FileStateStore(str(path)),
        key_store_factory=lambda: key_store,
        base_dir=BASE_DIR,
    )
    access.migrate_null_limits()
    caller = access._caller_from(
        [record for record in access._state()["callers"] if record["id"] == "cal_pro"][0], None)
    assert access.limits_for(caller)["rate_limit_per_minute"] == 60


# ---------------------------------------------------------------- expiry
def test_an_expired_key_is_refused(access, key_store, tmp_path):
    state_path = tmp_path / "expiring.json"
    state_path.write_text(json.dumps({"version": 3, "callers": [{
        "id": "cal_" + __import__("hashlib").sha256(TEST_KEY.encode()).hexdigest()[:16],
        "label": "test-caller",
        "sha256": __import__("hashlib").sha256(TEST_KEY.encode()).hexdigest(),
        "plan": "free", "status": "active", "created_at": "2026-12-15T12:00:00.000Z",
        "origin": "state", "expires_at": "2026-12-20",
    }], "requests": []}), encoding="utf-8")
    expiring = AccessControl(
        plans=PlanCatalogue(base_dir=BASE_DIR),
        store_factory=lambda: FileStateStore(str(state_path)),
        key_store_factory=lambda: key_store,
        base_dir=BASE_DIR,
    )
    with pytest.raises(Exception) as denied:
        expiring.authenticate(TEST_KEY)
    assert getattr(denied.value, "reason", "") == "caller_expired"
    assert getattr(denied.value, "http_status", 0) == 403
