# -*- coding: utf-8 -*-
"""Access requests, callers, plans and suspension.

The rules these tests hold: a request issues nothing, a plan is a field that can
change without a deploy, a suspension is in force on the next request, and the
key store never holds a usable secret.
"""
from __future__ import annotations

import json

import pytest

from conftest import REVOKED_KEY, TEST_KEY
from engine.access import (
    AccessControl,
    AccessError,
    FileStateStore,
    RedisRestStateStore,
    StateUnavailable,
    state_store_from_env,
)
from engine.keys import hash_key
from engine.plans import PlanCatalogue


def state_document(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def pending_request(access, email="ada@example.test", name="Ada", use_case="Testing my own domains only."):
    access.submit_request(name, email, use_case, "0123456789abcdef")
    return access.list_requests()[0]


# ---------------------------------------------------------------- callers
def test_a_committed_key_is_active_and_on_the_default_plan(access):
    caller = access.authenticate(TEST_KEY)
    assert caller.label == "test-caller"
    assert caller.status == "active"
    assert caller.plan == "free"
    assert caller.sha256 == hash_key(TEST_KEY)


def test_an_unknown_key_is_refused(access):
    with pytest.raises(AccessError) as denied:
        access.authenticate("nope-0123456789abcdefghijklmnop")
    assert denied.value.http_status == 401
    assert denied.value.reason == "unknown_key"


def test_a_short_key_is_refused(access):
    with pytest.raises(AccessError) as denied:
        access.authenticate("short")
    assert denied.value.http_status == 401


def test_a_revoked_key_in_the_committed_file_is_refused(access):
    with pytest.raises(AccessError) as denied:
        access.authenticate(REVOKED_KEY)
    assert denied.value.http_status == 401


def test_a_suspension_is_in_force_on_the_next_check(access):
    assert access.authenticate(TEST_KEY).status == "active"
    access.suspend("test-caller")
    with pytest.raises(AccessError) as denied:
        access.authenticate(TEST_KEY)
    assert denied.value.http_status == 403
    assert denied.value.reason == "caller_suspended"


def test_reactivating_restores_access(access):
    access.suspend("test-caller")
    access.reactivate("test-caller")
    assert access.authenticate(TEST_KEY).status == "active"


def test_a_suspension_survives_a_new_instance(access, tmp_path, key_store):
    access.suspend("test-caller")
    again = AccessControl(
        plans=PlanCatalogue(),
        store_factory=lambda: FileStateStore(str(tmp_path / "access_state.json")),
        key_store_factory=lambda: key_store,
    )
    with pytest.raises(AccessError):
        again.authenticate(TEST_KEY)


def test_a_revoked_caller_cannot_be_reactivated(access):
    with pytest.raises(AccessError) as denied:
        access.reactivate("retired-caller")
    assert denied.value.http_status == 409
    assert denied.value.reason == "revoked_in_file"


def test_suspending_an_unknown_caller_is_a_404(access):
    with pytest.raises(AccessError) as denied:
        access.suspend("nobody")
    assert denied.value.http_status == 404


# ---------------------------------------------------------------- plans
def test_a_plan_change_is_a_field_and_takes_effect(access):
    access.set_plan("test-caller", "pro")
    caller = access.authenticate(TEST_KEY)
    assert caller.plan == "pro"
    assert access.plan_limit(caller) == 60


def test_the_free_plan_declares_its_own_numbers(access):
    """The ceiling is a number on the plan, not a null that defers to the deployment."""
    caller = access.authenticate(TEST_KEY)
    numbers = access.limits_for(caller)
    assert numbers["source"] == "plan"
    assert numbers["rate_limit_per_minute"] == 10
    assert numbers["daily_quota"] == 100
    assert numbers["max_concurrency"] == 1
    assert access.plan_limit(caller) == 10


def test_an_unknown_plan_is_refused(access):
    with pytest.raises(AccessError) as denied:
        access.set_plan("test-caller", "platinum")
    assert denied.value.http_status == 400
    assert denied.value.reason == "unknown_plan"


def test_a_plan_added_to_the_file_is_available_without_a_code_change(tmp_path):
    path = tmp_path / "plans.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "default": "free",
                "plans": [
                    {"id": "free", "label": "Free", "rate_limit_per_minute": 10,
                     "daily_quota": 100, "max_concurrency": 1},
                    {"id": "studio", "label": "Studio", "rate_limit_per_minute": 300,
                     "daily_quota": 2000, "max_concurrency": 4},
                ],
            }
        ),
        encoding="utf-8",
    )
    catalogue = PlanCatalogue(str(path))
    assert catalogue.is_known("studio")
    assert catalogue.limit_for("studio") == 300
    assert catalogue.limit_for("pro") is None


def test_a_broken_plans_file_falls_back_without_locking_anyone_out(tmp_path):
    path = tmp_path / "plans.json"
    path.write_text("{not json", encoding="utf-8")
    catalogue = PlanCatalogue(str(path))
    assert catalogue.load_error
    assert catalogue.default_id == "free"
    # The fallback declares the free numbers rather than leaving the ceiling unset:
    # a file that cannot be read must not become a deployment with no limit.
    assert catalogue.limit_for("free") == 10
    assert catalogue.numbers_for("free") == {"rate_limit_per_minute": 10,
                                             "daily_quota": 100, "max_concurrency": 1}


# ---------------------------------------------------------------- requests
def test_a_request_is_recorded_and_issues_nothing(access):
    before = len(access.list_callers())
    record = pending_request(access)
    assert record["status"] == "pending"
    assert record["email"] == "ada@example.test"
    assert record["caller_id"] is None
    assert "sha256" not in json.dumps(record)
    assert len(access.list_callers()) == before
    with pytest.raises(AccessError):
        # The requester still has no key to present.
        access.authenticate("ada-0123456789abcdefghijklmnop")


def test_the_same_email_twice_records_one_request(access):
    access.submit_request("Ada", "ada@example.test", "Testing my own domains only.", "aaa")
    second = access.submit_request("Ada", "ada@example.test", "Again, please.", "aaa")
    assert second == {"received": True}
    assert len(access.list_requests()) == 1


def test_too_many_pending_requests_from_one_address_is_a_429(access):
    for index in range(5):
        access.submit_request("Ada", "ada%d@example.test" % index, "Testing my own domains.", "same")
    with pytest.raises(AccessError) as denied:
        access.submit_request("Ada", "ada9@example.test", "Testing my own domains.", "same")
    assert denied.value.http_status == 429


@pytest.mark.parametrize(
    "fields, reason",
    [
        ({"name": "", "email": "a@b.co", "use_case": "Testing my own domains."}, "name_required"),
        ({"name": "Ada", "email": "nope", "use_case": "Testing my own domains."}, "invalid_email"),
        ({"name": "Ada", "email": "a@b.co", "use_case": "short"}, "use_case_too_short"),
        ({"name": "x" * 200, "email": "a@b.co", "use_case": "Testing my own domains."}, "name_too_long"),
    ],
)
def test_the_form_validates_its_fields(access, fields, reason):
    with pytest.raises(AccessError) as denied:
        access.submit_request(fields["name"], fields["email"], fields["use_case"], "aaa")
    assert denied.value.reason == reason
    assert access.list_requests() == []


# ---------------------------------------------------------------- approval
def test_approving_issues_a_key_once_and_stores_only_its_hash(access, tmp_path):
    record = pending_request(access)
    caller, plaintext = access.approve(record["id"], label="ada", plan="free")
    assert caller["label"] == "ada"
    assert caller["status"] == "active"
    assert len(plaintext) >= 40
    assert access.authenticate(plaintext).label == "ada"
    document = state_document(str(tmp_path / "access_state.json"))
    assert plaintext not in json.dumps(document)
    assert any(entry.get("sha256") == hash_key(plaintext) for entry in document["callers"])
    decided = access.list_requests()[0]
    assert decided["status"] == "approved"
    assert decided["caller_id"] == caller["id"]


def test_approving_twice_is_refused(access):
    record = pending_request(access)
    access.approve(record["id"], label="ada")
    with pytest.raises(AccessError) as denied:
        access.approve(record["id"], label="ada-two")
    assert denied.value.http_status == 409
    assert denied.value.reason == "request_already_decided"


def test_a_label_that_is_taken_is_refused(access):
    record = pending_request(access)
    with pytest.raises(AccessError) as denied:
        access.approve(record["id"], label="test-caller")
    assert denied.value.reason == "label_taken"


def test_a_new_caller_can_be_suspended_and_the_key_stops_working(access):
    record = pending_request(access)
    caller, plaintext = access.approve(record["id"], label="ada")
    access.suspend(caller["id"])
    with pytest.raises(AccessError) as denied:
        access.authenticate(plaintext)
    assert denied.value.reason == "caller_suspended"


def test_rejecting_a_request_issues_nothing(access):
    record = pending_request(access)
    access.reject(record["id"], "not this time")
    assert access.list_requests()[0]["status"] == "rejected"
    assert all(row["label"] != "ada" for row in access.list_callers())


def test_a_listing_never_carries_a_hash(access):
    pending_request(access)
    for row in access.list_callers():
        assert "sha256" not in row
        assert TEST_KEY not in json.dumps(row)


def test_last_used_is_written_for_the_caller(access, tmp_path, key_store):
    access.authenticate(TEST_KEY)
    used = FileStateStore(str(tmp_path / "access_state.json")).last_used_map()
    assert used, "last used was not recorded"
    assert all(value.endswith("Z") for value in used.values())


# ---------------------------------------------------------------- the store
class BrokenStore:
    kind = "broken"

    def load_doc(self):
        raise StateUnavailable("down")

    def save_doc(self, doc):
        raise StateUnavailable("down")

    def last_used_map(self):
        return {}

    def set_last_used(self, caller_id, moment):
        raise StateUnavailable("down")


def test_a_state_store_that_cannot_be_read_denies_everyone(key_store):
    access = AccessControl(
        plans=PlanCatalogue(),
        store_factory=lambda: BrokenStore(),
        key_store_factory=lambda: key_store,
    )
    with pytest.raises(AccessError) as denied:
        access.authenticate(TEST_KEY)
    assert denied.value.http_status == 503
    assert denied.value.reason == "access_state_unavailable"


def test_an_unwritable_store_says_the_change_was_not_saved(key_store):
    access = AccessControl(
        plans=PlanCatalogue(),
        store_factory=lambda: BrokenStore(),
        key_store_factory=lambda: key_store,
    )
    with pytest.raises(AccessError) as denied:
        access.suspend("test-caller")
    assert denied.value.http_status == 503
    assert denied.value.reason == "access_state_unavailable"


def test_the_redis_store_is_chosen_when_a_url_and_token_are_set(tmp_path):
    store = state_store_from_env(
        base_dir=str(tmp_path),
        env={"ARSENAL_STATE_URL": "https://redis.example.test", "ARSENAL_STATE_TOKEN": "t"},
    )
    assert store.kind == "redis"


def test_the_file_store_is_the_default(tmp_path):
    store = state_store_from_env(base_dir=str(tmp_path), env={})
    assert store.kind == "file"
    assert store.path == str(tmp_path / "data" / "access" / "state.json")


def test_the_redis_store_speaks_the_rest_protocol(monkeypatch):
    sent = []

    class Response:
        status_code = 200

        def __init__(self, payload):
            self._payload = payload

        def json(self):
            return self._payload

    def fake_post(url, json=None, headers=None, timeout=None):
        sent.append({"url": url, "command": json, "headers": headers})
        if json[0] == "GET":
            return Response({"result": '{"version": 2, "callers": [], "requests": []}'})
        if json[0] == "HGETALL":
            return Response({"result": ["cal_1", "2026-12-16T20:00:00.000Z"]})
        return Response({"result": "OK"})

    monkeypatch.setattr("requests.post", fake_post)
    store = RedisRestStateStore("https://redis.example.test/", "token-value")
    assert store.load_doc() == {"version": 2, "callers": [], "requests": []}
    store.save_doc({"version": 2, "callers": [], "requests": []})
    assert store.last_used_map() == {"cal_1": "2026-12-16T20:00:00.000Z"}
    store.set_last_used("cal_1", "2026-12-16T20:01:00.000Z")
    assert [item["command"][0] for item in sent] == ["GET", "SET", "HGETALL", "HSET"]
    assert sent[0]["url"] == "https://redis.example.test"
    assert sent[0]["headers"]["Authorization"] == "Bearer token-value"
    assert "token-value" not in json.dumps(sent[0]["command"])
