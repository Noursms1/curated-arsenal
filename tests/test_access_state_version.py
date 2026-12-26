# -*- coding: utf-8 -*-
"""The state document's version, and the event a deletion writes.

Two branches changed the same document. One added ``events`` (the limits work), the
other added ``deletions`` (the delete endpoint), and neither version could describe
the merged shape. This file holds the four things the merge has to be true about:

  * every shape this build has written converts to the current version without loss,
    and a field the version did not have comes back empty rather than invented;
  * a version this build does not know, or a field of the wrong shape, is refused
    rather than read in part - and the last test in the first section shows what the
    pre-merge code actually does with a document from the merged build, because that
    is the rollback question and it deserves a measurement, not an assumption;
  * every save writes the current version;
  * a deletion writes a deletion record and an event in one save, from one reading of
    the clock, with the actor taken from the admin credential and never from the body.
"""
from __future__ import annotations

import json
import subprocess
import sys
import types

import pytest

from conftest import ADMIN_SECRET, BASE_DIR, TEST_KEY

from engine import access as access_module
from engine.access import (
    AccessControl,
    AccessError,
    FileStateStore,
    STATE_SCHEMAS,
    STATE_VERSION,
    StateUnavailable,
    _normalise_state,
)
from engine.keys import KeyStore, hash_key
from engine.plans import PlanCatalogue

# The commit this branch was on before the delete branch was merged into it. It is
# the pre-merge reader, and the rollback question is about code like it.
BEFORE_MERGE = "765ce6818e80a9c1bcd7c4e14e71dc44cb41386d"


def caller_record(**overrides):
    record = {
        "id": "cal_abc", "label": "laptop", "sha256": "a" * 64, "plan": "free",
        "status": "active", "created_at": "2026-12-15T12:00:00.000Z", "origin": "state",
        "account": "acct-one", "expires_at": None,
        "declared": {"rate_limit_per_minute": 10, "daily_quota": 100,
                     "max_concurrency": 1, "reason": "written down", "source": "migration"},
        "limits": None, "rate_limit_per_minute": None,
    }
    record.update(overrides)
    return record


def deletion_record(**overrides):
    record = {"id": "del_1", "at": "2026-12-23T10:00:00.000Z", "actor": "admin",
              "object": "caller"}
    record.update(overrides)
    return record


def event_record(**overrides):
    record = {"id": "evt_1", "at": "2026-12-23T10:00:00.000Z", "action": "plan_changed",
              "caller": "laptop", "caller_id": "cal_abc", "before": {"plan": "free"},
              "after": {"plan": "pro"}, "reason": "moved", "actor": "admin"}
    record.update(overrides)
    return record


# ---------------------------------------------------------------- the conversion
def test_productions_shape_converts_to_the_current_version_with_empty_new_fields():
    """Version 2 before either branch: callers, requests, revoked digests."""
    converted = _normalise_state({
        "version": 2,
        "callers": [caller_record()],
        "requests": [{"id": "req_1", "name": "Ada", "email": "ada@example.test",
                      "use_case": "my own domains", "status": "pending",
                      "created_at": "2026-12-15T12:00:00.000Z"}],
        "revoked_digests": ["b" * 64],
    })
    assert converted["version"] == STATE_VERSION == 7
    assert converted["settings"] == {}
    assert [item["id"] for item in converted["callers"]] == ["cal_abc"]
    assert [item["id"] for item in converted["requests"]] == ["req_1"]
    assert converted["revoked_digests"] == ["b" * 64]
    assert converted["deletions"] == []
    assert converted["events"] == []


def test_the_delete_branchs_shape_keeps_its_deletions():
    """Version 2 written by the delete branch: it added deletions without a bump."""
    converted = _normalise_state({
        "version": 2, "callers": [], "requests": [], "revoked_digests": [],
        "deletions": [deletion_record()],
    })
    assert converted["version"] == STATE_VERSION == 7
    assert converted["settings"] == {}
    assert [item["id"] for item in converted["deletions"]] == ["del_1"]
    assert converted["events"] == []


def test_the_limits_branchs_shape_keeps_its_events():
    """Version 3: the limits work, which added events and no deletions."""
    converted = _normalise_state({
        "version": 3, "callers": [caller_record()], "requests": [], "revoked_digests": [],
        "events": [event_record()],
    })
    assert converted["version"] == STATE_VERSION == 7
    assert converted["settings"] == {}
    assert [item["id"] for item in converted["events"]] == ["evt_1"]
    assert converted["deletions"] == []
    assert converted["callers"][0]["declared"]["daily_quota"] == 100


def test_a_version_four_document_keeps_every_field_when_it_converts():
    document = {
        "version": 4, "callers": [caller_record()], "requests": [], "revoked_digests": [],
        "deletions": [deletion_record()], "events": [event_record()],
    }
    converted = _normalise_state(document)
    assert converted["version"] == STATE_VERSION == 7
    assert converted["settings"] == {}
    assert len(converted["callers"]) == 1
    assert len(converted["deletions"]) == 1
    assert len(converted["events"]) == 1


def test_a_version_five_document_keeps_its_settings_and_its_notification():
    """The fields version 5 added, read back as they were written."""
    converted = _normalise_state({
        "version": 5, "callers": [], "revoked_digests": [],
        "requests": [{"id": "req_1", "name": "Ada", "email": "ada@example.test",
                      "use_case": "my own domains", "status": "pending",
                      "created_at": "2026-12-26T12:00:00.000Z",
                      "notification": {"state": "sent", "attempts": 1,
                                       "destination": "owner@example.test"}}],
        "deletions": [], "events": [],
        "settings": {"access_notification_email": "owner@example.test", "n": 3},
    })
    assert converted["version"] == STATE_VERSION == 7
    assert converted["settings"]["access_notification_email"] == "owner@example.test"
    assert converted["requests"][0]["notification"]["state"] == "sent"
    # A setting is a value a reader can act on, so a nested structure is dropped
    # rather than carried around unread.
    assert _normalise_state({"version": 5, "callers": [], "requests": [],
                             "revoked_digests": [], "deletions": [], "events": [],
                             "settings": {"nested": {"a": 1}, "flat": "yes"}})["settings"] == {
        "flat": "yes"}


def test_a_deletion_that_predates_the_event_list_gets_no_invented_event():
    """No manufactured backfill: the absence is the record."""
    converted = _normalise_state({
        "version": 2, "callers": [], "requests": [], "revoked_digests": [],
        "deletions": [deletion_record(), deletion_record(id="del_2")],
    })
    assert len(converted["deletions"]) == 2
    assert converted["events"] == []


# ---------------------------------------------------------------- the refusals
@pytest.mark.parametrize("document", [
    {"callers": [], "requests": []},
    {"version": 8, "callers": [], "requests": []},
    {"version": 1, "callers": [], "requests": []},
    {"version": "4", "callers": [], "requests": []},
    {"version": 4.0, "callers": [], "requests": []},
    {"version": True, "callers": [], "requests": []},
])
def test_a_version_this_build_does_not_know_is_refused(document):
    with pytest.raises(access_module.StateUnreadable):
        _normalise_state(document)


@pytest.mark.parametrize("document", [
    {"version": 4, "callers": {}, "requests": []},
    {"version": 4, "callers": [], "requests": "none"},
    {"version": 4, "callers": [], "requests": [], "events": {"not": "a list"}},
    {"version": 4, "callers": [], "requests": [], "deletions": 3},
])
def test_a_field_of_the_wrong_shape_is_refused(document):
    with pytest.raises(access_module.StateUnreadable):
        _normalise_state(document)


def test_a_field_its_version_cannot_carry_is_refused():
    """A version 2 document carrying events means the version is wrong."""
    with pytest.raises(access_module.StateUnreadable) as refused:
        _normalise_state({"version": 2, "callers": [], "requests": [],
                          "events": [event_record()]})
    assert "events" in str(refused.value)
    with pytest.raises(access_module.StateUnreadable) as refused:
        _normalise_state({"version": 3, "callers": [], "requests": [],
                          "deletions": [deletion_record()]})
    assert "deletions" in str(refused.value)


def test_an_unreadable_version_denies_every_caller(tmp_path, key_store):
    """Fail closed: a document this build will not read is not a document to trust."""
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"version": 9, "callers": [], "requests": []}),
                    encoding="utf-8")
    control = AccessControl(
        plans=PlanCatalogue(base_dir=BASE_DIR),
        store_factory=lambda: FileStateStore(str(path)),
        key_store_factory=lambda: key_store,
        base_dir=BASE_DIR,
    )
    with pytest.raises(AccessError) as denied:
        control.authenticate(TEST_KEY)
    assert denied.value.http_status == 503
    assert denied.value.reason == "access_state_unreadable"
    # And the document was not rewritten by the refusal.
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == 9


def test_every_save_writes_the_current_version(access):
    """A v2 document that an admin action touches is saved as the current version."""
    document = {"version": 2, "callers": [caller_record()], "requests": [],
                "revoked_digests": []}
    access.store.save_doc(document)
    access.set_plan("laptop", "pro")
    stored = access.store.load_doc()
    assert stored["version"] == STATE_VERSION == 7
    assert "deletions" in stored and "events" in stored and stored["settings"] == {}


def test_the_shipped_schema_table_covers_every_version_the_constant_moves_through():
    assert sorted(STATE_SCHEMAS) == [2, 3, 4, 5, 6, 7]
    assert STATE_VERSION == max(STATE_SCHEMAS)


# ---------------------------------------------------------------- the rollback
def _module_from(commit, name):
    """One module from a commit, executed against this tree's package."""
    source = subprocess.run(
        ["git", "show", "%s:engine/access.py" % commit],
        cwd=BASE_DIR, capture_output=True, text=True,
    )
    assert source.returncode == 0, source.stderr
    module = types.ModuleType(name)
    module.__package__ = "engine"
    module.__name__ = name
    sys.modules[name] = module
    exec(compile(source.stdout, "<%s>" % commit, "exec"), module.__dict__)
    return module


def test_the_pre_merge_reader_does_not_refuse_a_newer_document_and_that_is_the_limit():
    """Measured, not assumed: older code reads what it knows and drops the rest.

    This is the rollback limit stated as a fact rather than a hope. A build that
    predates version 4 does not refuse a version 4 document - it reads the fields it
    recognises and writes back a document without ``deletions``, so the deletion
    records are lost the next time anything is saved. There is no mechanism here to
    make older code refuse, and inventing one would be a claim this build cannot
    keep: the constraint is that a rollback must not run against a version 4 store
    unless the deletion records are exported first.
    """
    before = _module_from(BEFORE_MERGE, "engine._access_before_merge")
    assert before.STATE_VERSION == 3
    document = {
        "version": 4, "callers": [], "requests": [], "revoked_digests": [],
        "deletions": [deletion_record()], "events": [event_record()],
    }
    converted = before._normalise_state(document)
    assert converted["version"] == 3
    assert "deletions" not in converted
    assert len(converted["events"]) == 1


# ---------------------------------------------------------------- the deletion event
class FailingStore(FileStateStore):
    """A store that reads fine and refuses every write."""

    def save_doc(self, doc):
        raise StateUnavailable("the store is down")


def test_a_deletion_and_its_event_name_the_same_actor_object_and_time(access, key_store,
                                                                     tmp_path):
    request = {"id": "req_1", "name": "Ada", "email": "ada@example.test",
               "use_case": "my own domains", "status": "pending",
               "created_at": "2026-12-15T12:00:00.000Z", "decided_at": None,
               "decided_note": None, "caller_id": None, "address_hash": None}
    state = {"version": 4, "callers": [], "requests": [request], "revoked_digests": [],
             "deletions": [], "events": []}
    access.store.save_doc(state)

    access.delete_request("req_1", actor="admin")

    stored = access.store.load_doc()
    deletion = stored["deletions"][-1]
    event = [item for item in stored["events"] if item["action"] == "deleted"][-1]
    assert deletion["at"] == event["at"]
    assert deletion["actor"] == event["actor"] == "admin"
    assert deletion["object"] == event["after"]["object"] == "request"
    assert event["after"]["count"] == 1
    assert event["caller"] is None and event["caller_id"] is None


def test_the_actor_comes_from_the_admin_credential_not_the_body(access_client,
                                                               admin_headers):
    access_client.post("/api/access/request", json={
        "name": "Ada Lovelace", "email": "ada@example.test",
        "use_case": "Recon on domains I own, and on two programs I am a member of."})
    request_id = access_client.get("/api/admin/requests",
                                   headers=admin_headers).get_json()["result"]["requests"][0]["id"]
    response = access_client.delete(
        "/api/admin/requests/%s" % request_id, headers=admin_headers,
        json={"actor": "somebody-else", "object": "everything"},
    )
    assert response.status_code == 200
    event = access_client.get("/api/admin/events", headers=admin_headers).get_json()[
        "result"]["events"][0]
    assert event["action"] == "deleted"
    assert event["actor"] == "admin"
    assert event["after"]["object"] == "request"


def test_a_failed_save_leaves_neither_the_deletion_nor_the_event(tmp_path, key_store):
    path = tmp_path / "state.json"
    state = {"version": 4, "callers": [], "requests": [{
        "id": "req_1", "name": "Ada", "email": "ada@example.test", "use_case": "mine",
        "status": "pending", "created_at": "2026-12-15T12:00:00.000Z",
        "decided_at": None, "decided_note": None, "caller_id": None,
        "address_hash": None}], "revoked_digests": [], "deletions": [], "events": []}
    FileStateStore(str(path)).save_doc(state)
    control = AccessControl(
        plans=PlanCatalogue(base_dir=BASE_DIR),
        store_factory=lambda: FailingStore(str(path)),
        key_store_factory=lambda: key_store,
        base_dir=BASE_DIR,
    )
    with pytest.raises(AccessError) as denied:
        control.delete_request("req_1", actor="admin")
    assert denied.value.reason == "access_state_unwritable"
    stored = FileStateStore(str(path)).load_doc()
    assert stored["deletions"] == []
    assert stored["events"] == []
    assert [item["id"] for item in stored["requests"]] == ["req_1"]


def test_a_refused_deletion_writes_no_event(access):
    state = {"version": 4, "callers": [], "requests": [], "revoked_digests": [],
             "deletions": [], "events": []}
    access.store.save_doc(state)
    with pytest.raises(AccessError):
        access.delete_request("req_missing", actor="admin")
    stored = access.store.load_doc()
    assert stored["deletions"] == []
    assert stored["events"] == []


def test_two_deletions_write_one_event_each_with_its_own_object(access):
    requests = [{"id": "req_%d" % number, "name": "Ada", "email": "ada@example.test",
                 "use_case": "mine", "status": "pending",
                 "created_at": "2026-12-15T12:00:00.000Z", "decided_at": None,
                 "decided_note": None, "caller_id": None, "address_hash": None}
                for number in (1, 2)]
    access.store.save_doc({"version": 4, "callers": [], "requests": requests,
                           "revoked_digests": [], "deletions": [], "events": []})
    access.delete_request("req_1", actor="admin")
    access.delete_request("req_2", actor="admin")
    stored = access.store.load_doc()
    events = [item for item in stored["events"] if item["action"] == "deleted"]
    assert len(events) == 2
    assert [item["after"]["object"] for item in events] == ["request", "request"]
    assert [item["after"]["count"] for item in events] == [1, 1]
    # Two deletions inside one millisecond still have a fixed order, and neither
    # carries the address or the name that went with the records.
    assert "ada@example.test" not in json.dumps(events)
    assert "Ada" not in json.dumps(events)


def test_the_badge_cache_cannot_write_into_the_access_document(tmp_path, monkeypatch):
    """The cache has its own store: it used to create a document with no version.

    A badge written into a fresh store left ``{"h1:automation:...": ...}`` where the
    access document belongs. The access layer then read a document with no version -
    which is a refusal now, and was an empty caller list before - so one cache write
    could stop every key from working.
    """
    from engine import program_automation

    monkeypatch.setenv("ARSENAL_STATE_PATH", str(tmp_path / "access_state.json"))
    badge_store = program_automation.store_from_env()
    assert badge_store.path != str(tmp_path / "access_state.json")
    assert program_automation.remember(badge_store, "acme", program_automation.NOT_READ,
                                       source=program_automation.SOURCE_PROGRAM_LIST) is True
    assert not (tmp_path / "access_state.json").exists()
    assert badge_store.load_doc()


# ---------------------------------------------------------------- a real production document
def production_version_four_document():
    """A version 4 document as main writes it today: one of each thing it holds."""
    return {
        "version": 4,
        "callers": [{
            "id": "cal_4eb9fb862fed5ce4", "label": "arsenal-own-hunt", "sha256": "a" * 64,
            "plan": "free", "status": "active", "created_at": "2026-12-20T09:00:00.000Z",
            "origin": "baseline", "account": "nsmsos30@gmail.com", "expires_at": None,
            "declared": {"rate_limit_per_minute": 10, "daily_quota": 100,
                         "max_concurrency": 1, "reason": "migration", "source": "migration"},
            "limits": None, "rate_limit_per_minute": None, "note": None,
        }],
        "requests": [{
            "id": "req_abc123", "name": "Ada Lovelace", "email": "ada@example.test",
            "use_case": "recon on domains I own", "status": "pending",
            "created_at": "2026-12-24T11:00:00.000Z", "decided_at": None,
            "decided_note": None, "caller_id": None, "address_hash": "0123456789abcdef",
        }],
        "revoked_digests": ["b" * 64],
        "deletions": [{"id": "del_1", "at": "2026-12-23T09:00:00.000Z", "actor": "admin",
                       "object": "caller", "label": "old-key"}],
        "events": [{"id": "evt_1", "at": "2026-12-23T10:00:00.000Z", "action": "plan_changed",
                    "caller": "arsenal-own-hunt", "caller_id": "cal_4eb9fb862fed5ce4",
                    "before": {"plan": "free"}, "after": {"plan": "pro"},
                    "reason": "moved", "actor": "admin"}],
    }


def _control_over(path):
    from engine.access import FileStateStore

    return AccessControl(plans=PlanCatalogue(base_dir=BASE_DIR),
                         store_factory=lambda: FileStateStore(str(path)),
                         base_dir=BASE_DIR)


def _written(tmp_path):
    """A real v4 file on disk, read by this build and written once, as production will be."""
    path = tmp_path / "state.json"
    path.write_text(json.dumps(production_version_four_document(), indent=2) + "\n",
                    encoding="utf-8")
    control = _control_over(path)
    control.submit_request("Grace Hopper", "grace@example.test", "my own domains",
                           "abcdef0123456789")
    return path, json.loads(path.read_text(encoding="utf-8"))


def test_a_real_version_four_document_upgrades_to_the_current_version_without_losing_a_field(tmp_path):
    """The document production holds today, carried to the current version by one write."""
    path, document = _written(tmp_path)

    assert document["version"] == STATE_VERSION == 7
    assert document["settings"] == {}
    assert document["invitations"] == []
    assert document["invitation_sends"] == []
    assert document["suppressions"] == []
    # Everything version 4 held is still there, unchanged.
    assert [caller["label"] for caller in document["callers"]] == ["arsenal-own-hunt"]
    assert document["callers"][0]["declared"]["daily_quota"] == 100
    assert document["revoked_digests"] == ["b" * 64]
    assert document["deletions"][0]["id"] == "del_1"
    assert document["events"][0]["id"] == "evt_1"
    assert document["events"][0]["after"] == {"plan": "pro"}
    assert [request["name"] for request in document["requests"]] == [
        "Ada Lovelace", "Grace Hopper"]
    assert document["requests"][0]["address_hash"] == "0123456789abcdef"


def test_upgrading_an_upgraded_document_again_leaves_it_byte_identical(tmp_path):
    """A second save with nothing changed writes the same bytes: the upgrade settles."""
    path, _document = _written(tmp_path)
    first = path.read_bytes()

    control = _control_over(path)
    control._save(control._state())

    assert path.read_bytes() == first
    assert json.loads(first.decode("utf-8"))["version"] == STATE_VERSION
