# -*- coding: utf-8 -*-
"""What a key may read, and what the owner can read back about a key.

The defect these hold shut: one key could read every caller's target, findings
and report, and nothing recorded what a key did. A client token was in the wild
with both of those true.
"""
from __future__ import annotations

import json

import pytest

from conftest import PROGRAM, SCOPE_HOST

KEY_A = "key-a-0123456789abcdefghijklmn"
KEY_B = "key-b-0123456789abcdefghijklmn"
AUTH_A = {"X-Arsenal-Key": KEY_A}
AUTH_B = {"X-Arsenal-Key": KEY_B}


@pytest.fixture
def two_keys(client, tmp_path):
    """A client whose key store holds two callers, so ownership can be tested."""
    from app import app
    from engine.keys import KeyStore, hash_key

    payload = {
        "version": 1,
        "keys": [
            {"label": "caller-a", "sha256": hash_key(KEY_A),
             "created_at": "2026-12-22T08:00:00.000Z", "revoked": False},
            {"label": "caller-b", "sha256": hash_key(KEY_B),
             "created_at": "2026-12-22T08:00:00.000Z", "revoked": False},
        ],
    }
    path = tmp_path / "two_keys.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    app.config["ARSENAL_KEY_STORE"] = KeyStore(str(path))
    yield client


def _scan(client, auth, monkeypatch, titles=("Stays",)):
    from app import runner

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": [
                    {"title": title, "severity": "medium", "detail": title,
                     "kind": title} for title in titles]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/smart_scan",
                           json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
                           headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    return response.get_json()["result"]


# ------------------------------------------------------------------ reading
def test_one_key_does_not_see_another_keys_targets(two_keys, monkeypatch):
    _scan(two_keys, AUTH_A, monkeypatch)
    mine = two_keys.get("/api/history", headers=AUTH_A).get_json()["result"]
    theirs = two_keys.get("/api/history", headers=AUTH_B).get_json()["result"]
    assert [row["target"] for row in mine["targets"]] == [SCOPE_HOST]
    assert theirs["targets"] == []
    assert "caller-a" in mine["scope"]


def test_another_callers_run_is_not_found_rather_than_refused(two_keys, monkeypatch):
    _scan(two_keys, AUTH_A, monkeypatch)
    run_id = two_keys.get("/api/history", headers=AUTH_A).get_json()[
        "result"]["targets"][0]["last_run_id"]
    fetched = two_keys.get("/api/history/run/%s" % run_id, headers=AUTH_B)
    assert fetched.status_code == 404
    exported = two_keys.get("/api/history/run/%s/export" % run_id, headers=AUTH_B)
    assert exported.status_code == 404
    # The run's target is not leaked in the refusal either.
    assert SCOPE_HOST not in fetched.get_data(as_text=True)


def test_another_callers_run_cannot_be_validated_or_rewritten(two_keys, monkeypatch):
    _scan(two_keys, AUTH_A, monkeypatch)
    run_id = two_keys.get("/api/history", headers=AUTH_A).get_json()[
        "result"]["targets"][0]["last_run_id"]
    response = two_keys.post("/api/validate/run/%s" % run_id, json={}, headers=AUTH_B)
    assert response.status_code == 404


def test_a_targets_detail_is_read_from_the_callers_own_runs(two_keys, monkeypatch):
    _scan(two_keys, AUTH_A, monkeypatch)
    theirs = two_keys.get("/api/history/target",
                          query_string={"program": PROGRAM, "target": SCOPE_HOST},
                          headers=AUTH_B).get_json()["result"]
    assert theirs["run"] is None and theirs["history"] == []


# ------------------------------------------------------------------ the admin
def test_the_admin_view_reads_every_callers_runs_and_names_the_owner(
        two_keys, monkeypatch, admin_headers):
    _scan(two_keys, AUTH_A, monkeypatch)
    listing = two_keys.get("/api/admin/history", headers=admin_headers)
    assert listing.status_code == 200, listing.get_data(as_text=True)
    body = listing.get_json()["result"]
    assert [row["target"] for row in body["runs"]] == [SCOPE_HOST]
    assert body["runs"][0]["owner"] == "caller-a"


def test_the_admin_view_is_the_only_reader_that_sees_across_callers(
        two_keys, monkeypatch):
    _scan(two_keys, AUTH_A, monkeypatch)
    # No secret, no cross-caller view.
    assert two_keys.get("/api/admin/history").status_code in (401, 503)


def test_the_admin_hands_the_runs_kept_before_owners_existed_to_one_caller(
        two_keys, monkeypatch, admin_headers):
    from engine import history

    book = history.History()
    unowned = book.append(history.make_run(
        program=PROGRAM, target=SCOPE_HOST, route="run_tool", findings=[], tools=[],
        at="2026-12-22T09:00:00Z"))
    assert unowned["owner"] is None
    # It belongs to nobody, so no caller reads it.
    assert two_keys.get("/api/history", headers=AUTH_A).get_json()["result"]["targets"] == []

    claimed = two_keys.post("/api/admin/history/claim", json={"label": "caller-a"},
                            headers=admin_headers)
    assert claimed.status_code == 200, claimed.get_data(as_text=True)
    assert claimed.get_json()["result"]["runs_claimed"] == 1
    targets = two_keys.get("/api/history", headers=AUTH_A).get_json()["result"]["targets"]
    assert [row["target"] for row in targets] == [SCOPE_HOST]


def test_claiming_twice_is_safe_and_says_nothing_to_move(
        two_keys, admin_headers):
    from engine import history

    history.History().append(history.make_run(
        program=PROGRAM, target=SCOPE_HOST, route="run_tool", findings=[], tools=[],
        at="2026-12-22T09:30:00Z"))
    first = two_keys.post("/api/admin/history/claim", json={"label": "caller-a"},
                          headers=admin_headers).get_json()["result"]
    assert first["runs_claimed"] == 1
    second = two_keys.post("/api/admin/history/claim", json={"label": "caller-a"},
                           headers=admin_headers).get_json()["result"]
    assert second["runs_claimed"] == 0
    assert second["sentence"].startswith("Nothing to move")


def test_a_claim_with_no_label_is_refused(two_keys, admin_headers):
    response = two_keys.post("/api/admin/history/claim", json={}, headers=admin_headers)
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "label_required"


# ------------------------------------------------------------------ the record
def test_every_authenticated_run_leaves_one_usage_entry(
        two_keys, monkeypatch, admin_headers):
    _scan(two_keys, AUTH_A, monkeypatch)
    usage = two_keys.get("/api/admin/usage", headers=admin_headers)
    assert usage.status_code == 200, usage.get_data(as_text=True)
    body = usage.get_json()["result"]
    entries = body["entries"]
    assert entries, body
    assert {row["label"] for row in entries} == {"caller-a"}
    assert {row["target"] for row in entries} == {SCOPE_HOST}
    assert all(row["tool"] for row in entries)
    assert body["counts"]["by_label"] == {"caller-a": len(entries)}


def test_a_refused_call_is_recorded_against_the_key_that_made_it(
        two_keys, admin_headers):
    refused = two_keys.post("/api/run_tool/crtsh",
                            json={"args": ["not-listed.test"], "program": PROGRAM},
                            headers=AUTH_B)
    assert refused.status_code == 403
    body = two_keys.get("/api/admin/usage", headers=admin_headers).get_json()["result"]
    refusals = [row for row in body["entries"] if row["kind"] == "refused"]
    assert refusals and refusals[0]["label"] == "caller-b"
    assert refusals[0]["outcome"] == "not_in_scope"
    assert refusals[0]["http_status"] == 403


def test_the_usage_record_is_admin_only(two_keys):
    assert two_keys.get("/api/admin/usage").status_code in (401, 503)


# ------------------------------------------------------------------ the gate
def test_a_run_response_carries_the_line_a_price_may_attach_to(
        two_keys, monkeypatch):
    result = _scan(two_keys, AUTH_A, monkeypatch)
    billing = result["billing"]
    assert billing["lines"], billing
    assert all(line["tool_id"] for line in billing["lines"])
    # This build supplies no prices, so the order says it is not priced rather
    # than inventing a number.
    assert billing["priced"] is False
    assert billing["total"] is None


def test_a_verified_run_records_the_callers_first_result(
        two_keys, monkeypatch, profile, declare_tools, admin_headers):
    from app import runner

    declare_tools("crtsh")
    monkeypatch.setattr(
        runner, "run_tool",
        lambda *a, **k: {"status": "ok", "exit_code": 0, "timed_out": False,
                         "stderr": "", "duration_ms": 3,
                         # The middle verdict needs the surface and the time the
                         # run happened, so a route test that wants it has to let
                         # the runner report both.
                         "started_at": "2026-12-22T10:00:00Z",
                         "finished_at": "2026-12-22T10:00:01Z",
                         "stdout": json.dumps({"status": "completed", "findings": [],
                                               "requests_sent": 2})},
    )
    response = two_keys.post(
        "/api/run_tool/crtsh",
        json={"args": ["api.any-program.test"], "program": "any-program",
              "allow_attested": True, "scope_entry": "*.any-program.test"},
        headers=AUTH_A,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["verdict"] == "no_finding_in_checked_scope"
    body = two_keys.get("/api/admin/usage", headers=admin_headers).get_json()["result"]
    summary = body["first_verified_result"]
    assert summary["callers_with_a_verified_result"] == 1
    assert summary["first"][0]["label"] == "caller-a"
    assert summary["first"][0]["verdict"] == "no_finding_in_checked_scope"


# -- the step ledger is one caller's work ----------------------------------


def test_a_second_key_does_not_see_another_callers_steps(two_keys, monkeypatch):
    """A program is public, so filtering the step list by it listed everyone's steps.

    What leaked was not a label: it was the target, the step kind and the time each
    approval was given, which is the shape of one caller's hunt.
    """
    _scan(two_keys, AUTH_A, monkeypatch)

    mine = two_keys.get("/api/steps?program=%s" % PROGRAM, headers=AUTH_A)
    assert mine.status_code == 200, mine.get_data(as_text=True)
    my_rows = mine.get_json()["result"]["steps"]
    assert my_rows, "the scan recorded no step for its own caller"
    assert any(SCOPE_HOST in json.dumps(row) for row in my_rows)

    theirs = two_keys.get("/api/steps?program=%s" % PROGRAM, headers=AUTH_B)
    assert theirs.status_code == 200, theirs.get_data(as_text=True)
    body = theirs.get_json()["result"]
    assert body["steps"] == [], body["steps"]
    assert SCOPE_HOST not in json.dumps(body), body

    exported = two_keys.get("/api/steps/export?program=%s" % PROGRAM, headers=AUTH_B)
    assert exported.status_code == 200, exported.get_data(as_text=True)
    assert SCOPE_HOST not in exported.get_data(as_text=True)


def test_the_history_claim_refuses_a_label_that_is_not_a_caller(two_keys, monkeypatch):
    """A typo there writes an owner no key can match, and the runs belong to nobody."""
    from conftest import ADMIN_SECRET

    monkeypatch.setenv("ARSENAL_ADMIN_SECRET", ADMIN_SECRET)

    refused = two_keys.post("/api/admin/history/claim", json={"label": "nobody by that name"},
                            headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert refused.status_code == 400, refused.get_data(as_text=True)
    assert refused.get_json()["error"]["detail"]["reason"] == "unknown_caller"

    accepted = two_keys.post("/api/admin/history/claim", json={"label": "caller-a"},
                             headers={"X-Arsenal-Admin": ADMIN_SECRET})
    assert accepted.status_code == 200, accepted.get_data(as_text=True)
