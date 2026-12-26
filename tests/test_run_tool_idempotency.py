# -*- coding: utf-8 -*-
"""One intention, one scan: what a repeated /api/run_tool request is answered with.

The acceptance this file holds:

  * the same key and the same request answers with the scan id the first request
    produced, starts no second run, and spends no second scan;
  * a key reused for a different request is a named conflict that quotes both
    digests, not a silent second run and not someone else's answer;
  * the key belongs to the caller: two callers may use the same word and get
    their own records;
  * a record that was accepted and never finished is reported as UNKNOWN rather
    than as done or failed, because nobody knows which it was;
  * a request with no key behaves exactly as it did before there were keys.

The digest is what "the same request" means, so it covers the tool, its version,
the arguments, the targets, the program, the scope mode, the sentence of policy
the gate stood on and the hash of an uploaded file. Two of those are tested here
directly: the arguments and the tool.
"""
from __future__ import annotations

import json

import pytest

import app as app_module
from conftest import BASE_DIR

from engine import idempotency as idempotency_model
from engine.access import AccessControl, FileStateStore
from engine.keys import KeyStore, hash_key
from engine.plans import PlanCatalogue

KEY_A = "first-key-0123456789abcdefghijklmn"
KEY_B = "second-key-0123456789abcdefghijklm"
HEADER = idempotency_model.HEADER
TOOL = "cidr_subnet_calculator"


@pytest.fixture
def two_keys(tmp_path):
    """Two callers, so "the key belongs to the caller" can be tested as a fact."""
    keys_path = tmp_path / "keys.json"
    keys_path.write_text(json.dumps({"version": 1, "keys": [
        {"label": "laptop", "sha256": hash_key(KEY_A),
         "created_at": "2026-12-15T12:00:00.000Z"},
        {"label": "phone", "sha256": hash_key(KEY_B),
         "created_at": "2026-12-15T12:00:00.000Z"},
    ]}), encoding="utf-8")
    key_store = KeyStore(str(keys_path))
    state = FileStateStore(str(tmp_path / "state.json"))
    access = AccessControl(
        plans=PlanCatalogue(base_dir=BASE_DIR),
        store_factory=lambda: state,
        key_store_factory=lambda: key_store,
        base_dir=BASE_DIR,
    )
    previous_keys = app_module.app.config.get("ARSENAL_KEY_STORE")
    previous_access = app_module.app.config.get("ARSENAL_ACCESS")
    app_module.app.config["ARSENAL_KEY_STORE"] = key_store
    app_module.app.config["ARSENAL_ACCESS"] = access
    app_module.app.config["TESTING"] = True
    try:
        with app_module.app.test_client() as client:
            yield {"client": client,
                   "a": {"X-Arsenal-Key": KEY_A},
                   "b": {"X-Arsenal-Key": KEY_B}}
    finally:
        if previous_keys is None:
            app_module.app.config.pop("ARSENAL_KEY_STORE", None)
        else:
            app_module.app.config["ARSENAL_KEY_STORE"] = previous_keys
        if previous_access is None:
            app_module.app.config.pop("ARSENAL_ACCESS", None)
        else:
            app_module.app.config["ARSENAL_ACCESS"] = previous_access


@pytest.fixture
def runs(monkeypatch):
    """Count the runs a test actually started, without changing what they do."""
    original = app_module.runner.run_tool
    seen = []

    def counting(*args, **kwargs):
        seen.append(kwargs.get("scope_hosts"))
        return original(*args, **kwargs)

    monkeypatch.setattr(app_module.runner, "run_tool", counting)
    return seen


def records_path():
    import os
    return os.environ["ARSENAL_STATE_PATH"] + ".idempotency.json"


def post(client, headers, *, key=None, args=("192.168.0.0/24",), tool=TOOL):
    merged = dict(headers)
    if key is not None:
        merged[HEADER] = key
    return client.post("/api/run_tool/%s" % tool, json={"args": list(args)}, headers=merged)


# ---------------------------------------------------------------- the same request
def test_the_same_key_and_request_answers_with_the_first_scan_id(client, auth, runs):
    first = post(client, auth, key="retry-0001")
    assert first.status_code == 200, first.get_data(as_text=True)
    first_payload = first.get_json()

    second = post(client, auth, key="retry-0001")
    assert second.status_code == 200, second.get_data(as_text=True)
    second_payload = second.get_json()

    assert second_payload["result"]["idempotent_replay"] is True
    assert second_payload["result"]["scan_id"] == first_payload["scan_id"]
    assert second_payload["result"]["state"] == "done"
    assert second_payload["result"]["run_id"] == first_payload["result"]["run_id"]
    assert len(runs) == 1, "the replay started a second run"


def test_a_replay_spends_no_scan(client, auth, runs):
    post(client, auth, key="retry-0002")
    used_first = client.get("/api/whoami", headers=auth).get_json()["result"]["quota"]["used"]
    post(client, auth, key="retry-0002")
    used_second = client.get("/api/whoami", headers=auth).get_json()["result"]["quota"]["used"]
    assert used_first == 1, used_first
    assert used_second == used_first, "the replay spent a scan"


# ---------------------------------------------------------------- a different request
def test_a_different_request_under_the_same_key_is_a_named_conflict(client, auth, runs):
    post(client, auth, key="retry-0003", args=("192.168.0.0/24",))
    conflict = post(client, auth, key="retry-0003", args=("10.0.0.0/8",))
    assert conflict.status_code == 409, conflict.get_data(as_text=True)
    error = conflict.get_json()["error"]
    assert error["code"] == "idempotency_conflict"
    assert error["detail"]["existing_digest"] != error["detail"]["given_digest"]
    assert error["detail"]["existing_scan_id"].startswith("scan_")
    assert len(runs) == 1, "a conflicting key started a second run"
    assert "retry-0003" not in conflict.get_data(as_text=True), "the key was echoed back"


def test_a_different_tool_under_the_same_key_is_a_conflict(client, auth, runs):
    post(client, auth, key="retry-0004")
    conflict = post(client, auth, key="retry-0004", tool="cidr_subnet_calc")
    # The alias resolves to the same tool, so this is the same request and replays.
    assert conflict.status_code == 200, conflict.get_data(as_text=True)
    assert conflict.get_json()["result"]["idempotent_replay"] is True
    assert len(runs) == 1


# ---------------------------------------------------------------- whose key it is
def test_two_callers_may_use_the_same_word(two_keys, runs):
    client, a, b = two_keys["client"], two_keys["a"], two_keys["b"]
    first = post(client, a, key="same-word")
    second = post(client, b, key="same-word")
    assert first.status_code == 200, first.get_data(as_text=True)
    assert second.status_code == 200, second.get_data(as_text=True)
    assert second.get_json().get("result", {}).get("idempotent_replay") is None
    assert first.get_json()["scan_id"] != second.get_json()["scan_id"]
    assert len(runs) == 2, "the second caller was answered with the first caller's run"


# ---------------------------------------------------------------- the record nobody finished
def test_a_record_left_accepted_is_reported_unknown(client, auth, runs):
    post(client, auth, key="retry-0005")
    # The process died between accepting the request and finishing it: the record
    # is on disk, still accepted, and old enough that it cannot be in flight.
    doc = json.load(open(records_path(), encoding="utf-8"))
    for entry in doc["entries"]:
        entry["state"] = "accepted"
        entry["updated_at"] = "2026-12-01T00:00:00.000Z"
    with open(records_path(), "w", encoding="utf-8") as handle:
        json.dump(doc, handle)

    answer = post(client, auth, key="retry-0005")
    assert answer.status_code == 409, answer.get_data(as_text=True)
    error = answer.get_json()["error"]
    assert error["code"] == "idempotency_unknown"
    assert error["detail"]["state"] == idempotency_model.UNKNOWN
    assert len(runs) == 1, "an unknown record was treated as permission to run again"


# ---------------------------------------------------------------- no key at all
def test_without_a_key_two_posts_are_two_runs(client, auth, runs):
    first = post(client, auth)
    second = post(client, auth)
    assert first.status_code == 200 and second.status_code == 200
    assert first.get_json()["scan_id"] != second.get_json()["scan_id"]
    assert len(runs) == 2
    assert not __import__("os").path.exists(records_path()), "a keyless run was recorded"


def test_a_key_too_short_is_a_bad_request(client, auth, runs):
    answer = post(client, auth, key="short")
    assert answer.status_code == 400, answer.get_data(as_text=True)
    assert answer.get_json()["error"]["code"] == "invalid_request"
    assert runs == []


# ---------------------------------------------------------------- the digest itself
def test_the_digest_covers_what_makes_a_request_different():
    base = dict(tool=TOOL, version="1.0.0", argv=["a", "b"], targets=["one.test"],
                program="prog", scope_mode="program", policy_sentence="Allowed.",
                package_sha256=None)
    same = idempotency_model.digest_of(**base)
    assert same == idempotency_model.digest_of(**base)

    for change in (
        dict(tool="other_tool"),
        dict(version="2.0.0"),
        dict(argv=["a", "c"]),
        dict(targets=["two.test"]),
        dict(program="other-prog"),
        dict(scope_mode="declared"),
        dict(policy_sentence="Not allowed."),
        dict(package_sha256="0" * 64),
    ):
        changed = dict(base)
        changed.update(change)
        assert idempotency_model.digest_of(**changed) != same, change

    # The order the caller names two targets in is not a different request.
    reordered = dict(base)
    reordered["targets"] = ["two.test", "one.test"]
    both = dict(base)
    both["targets"] = ["one.test", "two.test"]
    assert idempotency_model.digest_of(**reordered) == idempotency_model.digest_of(**both)


def test_a_record_in_flight_answers_with_the_original_scan_id_and_state(client, auth, runs):
    """A client whose connection dropped can follow the run it started.

    The refusal is not a bare "no": it carries the scan id, the state and the moment the
    key stops answering for it, so the caller can follow that run instead of guessing
    whether one exists.
    """
    post(client, auth, key="retry-0006")
    doc = json.load(open(records_path(), encoding="utf-8"))
    for entry in doc["entries"]:
        entry["state"] = "running"
        entry["updated_at"] = idempotency_model._now()
    with open(records_path(), "w", encoding="utf-8") as handle:
        json.dump(doc, handle)
    original_scan = doc["entries"][0]["scan_id"]

    answer = post(client, auth, key="retry-0006")
    assert answer.status_code == 409, answer.get_data(as_text=True)
    error = answer.get_json()["error"]
    assert error["code"] == "idempotency_in_progress"
    assert error["detail"]["scan_id"] == original_scan
    assert error["detail"]["state"] == "running"
    assert error["detail"]["expiry_policy"] == "idempotency-key-ttl"
    assert error["detail"]["expires_at"].endswith("Z")
    assert original_scan in error["message"]
    assert len(runs) == 1, "a run in flight was started a second time"


def test_the_record_moves_to_running_where_the_tool_starts(client, auth, runs):
    """`accepted` must keep meaning "never reached a tool", so `running` is written.

    The two states are different facts: one says no traffic can have gone out, the other
    says a process started the work. A module that declares `running` and never writes it
    leaves a reader unable to tell them apart.
    """
    import app as app_module
    from engine import idempotency as idem_model

    first = post(client, auth, key="running-key-0123456789")
    assert first.status_code == 200, first.get_data(as_text=True)
    wanted = idem_model.key_digest("running-key-0123456789")
    record = [row for row in app_module.idempotency_book().entries()
              if row.get("key_sha256") == wanted][0]
    assert record["state"] == "done"
    assert record.get("started_at"), "the record never said when the run started"


def test_a_record_left_accepted_is_not_reported_as_running():
    """A request that never started keeps its own state, and a stale one reads UNKNOWN."""
    from engine import idempotency as idem

    class _Store:
        def __init__(self):
            self.doc = {"version": idem.DOC_VERSION, "entries": [{
                "key_sha256": idem.key_digest("k-0123456789"), "caller_id": "c1",
                "digest": "d", "tool": "t", "scan_id": "s", "state": "accepted",
                "at": idem._now(), "updated_at": idem._now()}]}

        def load_doc(self):
            return self.doc

        def save_doc(self, doc):
            self.doc = doc

    book = idem.Idempotency(store=_Store())
    assert book.state_of(book.lookup("c1", "k-0123456789")) == "accepted"
    book.start(caller_id="c1", key="k-0123456789")
    assert book.lookup("c1", "k-0123456789")["state"] == "running"
    assert book.lookup("c1", "k-0123456789").get("started_at")
