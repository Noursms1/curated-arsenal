# -*- coding: utf-8 -*-
"""Re-issuing a key: the new one works, the old one stops, and it stops for both origins.

A caller created by an approval lives in the state store; a caller that came from
`config/api_keys.json` lives in the file. Replacing the hash fixes the first and does nothing
for the second, because the file's entry for the old digest is still there and still valid - so
the revoked-digest set is what makes one action mean the same thing for both.
"""
from __future__ import annotations

from conftest import TEST_KEY


def _approve_a_caller(access_client, admin_headers):
    """A request, approved: a caller whose origin is the state store, and its key."""
    access_client.post("/api/access/request", json={
        "name": "Ada Lovelace",
        "email": "ada@example.test",
        "use_case": "Recon on domains I own.",
    })
    pending = access_client.get("/api/admin/requests", headers=admin_headers).get_json()
    request_id = pending["result"]["requests"][0]["id"]
    approved = access_client.post(
        "/api/admin/requests/%s/approve" % request_id,
        headers=admin_headers,
        json={"label": "reissued-caller", "plan": "free"},
    )
    assert approved.status_code == 200
    result = approved.get_json()["result"]
    return result["caller"]["id"], result["key"]


def test_a_state_caller_gets_a_new_key_and_the_old_one_is_refused(access_client, admin_headers):
    caller_id, old_key = _approve_a_caller(access_client, admin_headers)
    assert access_client.get("/api/whoami", headers={"X-Arsenal-Key": old_key}).status_code == 200

    response = access_client.post("/api/admin/callers/%s/reissue" % caller_id,
                                  headers=admin_headers)
    assert response.status_code == 200
    result = response.get_json()["result"]
    new_key = result["key"]
    assert new_key and new_key != old_key
    assert result["key_shown_once"] is True
    assert "cannot be shown again" in result["note"]
    assert response.headers.get("Cache-Control") == "no-store"

    assert access_client.get("/api/whoami", headers={"X-Arsenal-Key": old_key}).status_code == 401
    fresh = access_client.get("/api/whoami", headers={"X-Arsenal-Key": new_key})
    assert fresh.status_code == 200
    assert fresh.get_json()["result"]["key_label"] == "reissued-caller"


def test_a_baseline_caller_gets_a_new_key_and_the_old_one_is_refused(access_client, admin_headers,
                                                                    access):
    """The case that would otherwise keep working silently: the file still holds the old hash."""
    before = access_client.get("/api/whoami", headers={"X-Arsenal-Key": TEST_KEY})
    assert before.status_code == 200
    caller_id = [item for item in access.list_callers() if item["label"] == "test-caller"][0]["id"]

    response = access_client.post("/api/admin/callers/%s/reissue" % caller_id,
                                  headers=admin_headers)
    assert response.status_code == 200
    new_key = response.get_json()["result"]["key"]

    assert access_client.get("/api/whoami", headers={"X-Arsenal-Key": TEST_KEY}).status_code == 401, \
        "the key in the committed file must die when its caller is re-issued"
    assert access_client.get("/api/whoami", headers={"X-Arsenal-Key": new_key}).status_code == 200


def test_the_new_key_moves_last_used_off_never(access_client, admin_headers):
    caller_id, old_key = _approve_a_caller(access_client, admin_headers)
    new_key = access_client.post("/api/admin/callers/%s/reissue" % caller_id,
                                 headers=admin_headers).get_json()["result"]["key"]
    rows = access_client.get("/api/admin/callers", headers=admin_headers).get_json()["result"]
    before = [row for row in rows["callers"] if row["id"] == caller_id][0]
    assert before["last_used_at"] is None, "a key nobody has used reads as never"

    assert access_client.get("/api/whoami", headers={"X-Arsenal-Key": new_key}).status_code == 200
    rows = access_client.get("/api/admin/callers", headers=admin_headers).get_json()["result"]
    after = [row for row in rows["callers"] if row["id"] == caller_id][0]
    assert after["last_used_at"], "a key that was used must stop reading as never"


def test_reissue_needs_the_admin_secret_and_a_live_caller(access_client, admin_headers):
    caller_id, _ = _approve_a_caller(access_client, admin_headers)
    assert access_client.post("/api/admin/callers/%s/reissue" % caller_id).status_code == 401
    assert access_client.post("/api/admin/callers/caller_nope/reissue",
                              headers=admin_headers).status_code == 404

    access_client.post("/api/admin/callers/%s/suspend" % caller_id, headers=admin_headers)
    refused = access_client.post("/api/admin/callers/%s/reissue" % caller_id,
                                 headers=admin_headers)
    assert refused.status_code == 409
    assert "reactivate" in refused.get_json()["error"]["message"]
