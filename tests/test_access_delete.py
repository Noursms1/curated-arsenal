# -*- coding: utf-8 -*-
"""Deleting a request and deleting a caller: the record goes, a record of it stays.

A synthetic walkthrough left a request and a caller in the live store and there was
no way to take them out, so a caller that was suspended stayed in the list for good.
These tests hold the four conditions that make the way out safe:

  * a caller's key is revoked before the caller is removed, in one save, so no
    delete can leave a working key behind. The route does not refuse a live key:
    it revokes it and says so, and the test below says which of the two it does.
  * the personal data is gone - name, address, use case, hash - and the record
    that remains says only when, who and what kind of object.
  * the routes need the admin secret, like the rest of /admin, and the deletion
    is written to the audit log.
  * a request that is not there answers a clean 404, not a 500.
"""
from __future__ import annotations

import json

from conftest import TEST_KEY

FORM = {
    "name": "Ada Lovelace",
    "email": "ada@example.test",
    "use_case": "Recon on domains I own, and on two programs I am a member of.",
}


def _submit(access_client, **overrides):
    body = dict(FORM)
    body.update(overrides)
    assert access_client.post("/api/access/request", json=body).status_code == 200
    requests = access_client.get("/api/admin/requests",
                                headers={"X-Arsenal-Admin": _secret()}).get_json()
    return requests["result"]["requests"][0]


def _secret():
    from conftest import ADMIN_SECRET

    return ADMIN_SECRET


def _approve(access_client, admin_headers, label="ada-walkthrough"):
    """A request, approved: a caller in the state store and the one key it has."""
    request = _submit(access_client)
    approved = access_client.post(
        "/api/admin/requests/%s/approve" % request["id"],
        headers=admin_headers,
        json={"label": label, "plan": "free"},
    )
    assert approved.status_code == 200
    result = approved.get_json()["result"]
    return request, result["caller"], result["key"]


def _audit_lines(capsys):
    """The admin-action lines this test wrote to stderr, parsed."""
    lines = []
    for line in capsys.readouterr().err.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            record = json.loads(line)
        except ValueError:
            continue
        if record.get("action") == "delete":
            lines.append(record)
    return lines


# ---------------------------------------------------------------- a caller
def test_deleting_a_caller_revokes_its_key_first_and_the_key_stops_working(
    access_client, admin_headers, access
):
    """The route revokes rather than refuses: a live key is revoked, then removed.

    Whichever of the two a build chooses, the rule is that no delete may leave a
    working key behind. This one revokes in the same save that removes the
    caller, so the test asserts the key is dead afterwards and says the answer
    carried `key_revoked`.
    """
    _, caller, key = _approve(access_client, admin_headers)
    assert access_client.get("/api/whoami", headers={"X-Arsenal-Key": key}).status_code == 200

    response = access_client.delete("/api/admin/callers/%s" % caller["id"],
                                   headers=admin_headers)
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["deleted"] is True
    assert result["object"] == "caller"
    assert result["key_revoked"] is True

    refused = access_client.get("/api/whoami", headers={"X-Arsenal-Key": key})
    assert refused.status_code == 401
    assert refused.get_json()["error"]["detail"]["reason"] == "unknown_key"

    labels = [row["label"] for row in
              access_client.get("/api/admin/callers", headers=admin_headers)
              .get_json()["result"]["callers"]]
    assert caller["label"] not in labels
    # The key is dead because its digest is in the revoked set, not because the
    # record is missing: a hash left resolvable would come back on the next read.
    assert caller["label"] not in json.dumps(access.store.load_doc()["callers"])


def test_a_suspended_caller_can_be_deleted(access_client, admin_headers):
    """The case the route exists for: a suspended record could not leave the list."""
    _, caller, key = _approve(access_client, admin_headers)
    suspended = access_client.post("/api/admin/callers/%s/suspend" % caller["id"],
                                   headers=admin_headers)
    assert suspended.status_code == 200

    response = access_client.delete("/api/admin/callers/%s" % caller["id"],
                                    headers=admin_headers)
    assert response.status_code == 200
    assert response.get_json()["result"]["key_revoked"] is True
    assert access_client.get("/api/whoami", headers={"X-Arsenal-Key": key}).status_code in (401, 403)


def test_a_baseline_caller_is_refused_and_its_key_still_works(access_client, admin_headers, access):
    """The one delete that could leave a live key behind: the key is in the file."""
    caller_id = [row for row in access.list_callers() if row["label"] == "test-caller"][0]["id"]

    response = access_client.delete("/api/admin/callers/%s" % caller_id, headers=admin_headers)
    assert response.status_code == 409
    assert response.get_json()["error"]["detail"]["reason"] == "caller_in_baseline"
    assert access_client.get("/api/whoami", headers={"X-Arsenal-Key": TEST_KEY}).status_code == 200


def test_deleting_a_caller_that_is_not_there_is_a_404(access_client, admin_headers):
    response = access_client.delete("/api/admin/callers/cal_nothing", headers=admin_headers)
    assert response.status_code == 404
    assert response.get_json()["error"]["code"] == "not_found"
    assert response.get_json()["error"]["detail"]["reason"] == "caller_not_found"


# ---------------------------------------------------------------- a request
def test_a_request_can_be_deleted_and_leaves_the_admin_list(access_client, admin_headers):
    request = _submit(access_client)
    response = access_client.delete("/api/admin/requests/%s" % request["id"],
                                    headers=admin_headers)
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["deleted"] is True
    assert result["object"] == "request"

    listed = access_client.get("/api/admin/requests", headers=admin_headers).get_json()
    assert listed["result"]["total"] == 0
    assert listed["result"]["pending"] == 0


def test_deleting_a_request_that_does_not_exist_is_a_clean_not_found(access_client, admin_headers,
                                                                     capsys):
    response = access_client.delete("/api/admin/requests/req_nothing", headers=admin_headers)
    assert response.status_code == 404
    payload = response.get_json()
    assert payload["status"] == "error"
    assert payload["error"]["code"] == "not_found"
    assert payload["error"]["detail"]["reason"] == "request_not_found"
    assert _audit_lines(capsys) == []
    assert access_client.get("/api/admin/deletions", headers=admin_headers) \
        .get_json()["result"]["total"] == 0


def test_a_decided_request_can_be_deleted(access_client, admin_headers):
    """The walkthrough's record is approved, so a pending-only delete would not help."""
    request, _, _ = _approve(access_client, admin_headers)
    response = access_client.delete("/api/admin/requests/%s" % request["id"],
                                    headers=admin_headers)
    assert response.status_code == 200
    listed = access_client.get("/api/admin/requests", headers=admin_headers).get_json()
    assert listed["result"]["total"] == 0


# ---------------------------------------------------------------- the record
def test_a_deletion_leaves_a_record_with_no_personal_data_in_it(access_client, admin_headers,
                                                                access, capsys):
    """Both objects the walkthrough left: the caller and the request behind it."""
    request, caller, _ = _approve(access_client, admin_headers)
    assert access_client.delete("/api/admin/callers/%s" % caller["id"],
                                headers=admin_headers).status_code == 200
    assert access_client.delete("/api/admin/requests/%s" % request["id"],
                                headers=admin_headers).status_code == 200

    listed = access_client.get("/api/admin/deletions", headers=admin_headers).get_json()
    deletions = listed["result"]["deletions"]
    assert [item["object"] for item in deletions] == ["request", "caller"]
    for item in deletions:
        assert item["actor"] == "admin"
        assert item["at"]
        assert set(item) == {"id", "at", "actor", "object"}

    kept = json.dumps(deletions) + json.dumps(access.store.load_doc()["deletions"])
    for personal in ("ada@example.test", "Ada Lovelace", "domains I own",
                     request["id"], caller["id"], caller["label"]):
        assert personal not in kept

    # The state document itself no longer holds the request or the caller: no
    # address, no name, no use case, and no request record.
    document = json.dumps(access.store.load_doc())
    assert "ada@example.test" not in document
    assert "Ada Lovelace" not in document
    assert request["id"] not in document
    assert '"requests": []' in document

    # The caller's id does still appear, and deliberately: the event list is
    # append-only, so the approval that created the caller keeps the id it recorded
    # at the time, and a deletion does not rewrite history. What a deletion must not
    # do is add a new reference to the person, so the assertion is scoped to the
    # deletion's own records - the tombstone and the event it wrote.
    tombstones = json.dumps(access.store.load_doc()["deletions"])
    assert caller["id"] not in tombstones
    assert caller["label"] not in tombstones
    deleted_events = [event for event in access.store.load_doc()["events"]
                      if event["action"] == "deleted"]
    assert len(deleted_events) == 2
    for event in deleted_events:
        assert event["caller"] is None and event["caller_id"] is None
        assert caller["id"] not in json.dumps(event)
        assert caller["label"] not in json.dumps(event)

    # And the audit log has one line per deletion, with the same three facts.
    audit = _audit_lines(capsys)
    assert [item["object"] for item in audit] == ["caller", "request"]
    for item in audit:
        assert item["actor"] == "admin"
        assert item["outcome"] == "done"
        assert item["at"]
        assert "ada@example.test" not in json.dumps(item)
        assert caller["id"] not in json.dumps(item)


def test_the_audit_line_reaches_the_configured_file(access_client, admin_headers, tmp_path,
                                                    monkeypatch):
    path = tmp_path / "admin.jsonl"
    monkeypatch.setenv("ARSENAL_ADMIN_LOG", str(path))
    request = _submit(access_client)
    assert access_client.delete("/api/admin/requests/%s" % request["id"],
                                headers=admin_headers).status_code == 200
    lines = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert len(lines) == 1
    assert lines[0]["action"] == "delete"
    assert lines[0]["object"] == "request"
    assert lines[0]["actor"] == "admin"


# ---------------------------------------------------------------- the gate
def test_deleting_needs_the_admin_secret(access_client, admin_secret):
    request = _submit(access_client)
    missing = access_client.delete("/api/admin/requests/%s" % request["id"])
    assert missing.status_code == 401
    assert missing.get_json()["error"]["detail"]["reason"] == "admin_secret_wrong"

    wrong = access_client.delete(
        "/api/admin/requests/%s" % request["id"],
        headers={"X-Arsenal-Admin": "x" * len(admin_secret)},
    )
    assert wrong.status_code == 401

    caller_key = access_client.delete("/api/admin/callers/cal_anything",
                                     headers={"X-Arsenal-Key": TEST_KEY})
    assert caller_key.status_code == 401
    assert access_client.get("/api/admin/requests", headers={"X-Arsenal-Admin": admin_secret}) \
        .get_json()["result"]["total"] == 1


def test_deleting_is_off_while_the_admin_secret_is_unset(access_client, monkeypatch):
    monkeypatch.delenv("ARSENAL_ADMIN_SECRET", raising=False)
    response = access_client.delete("/api/admin/requests/req_anything",
                                    headers={"X-Arsenal-Admin": "x" * 40})
    assert response.status_code == 503
    assert response.get_json()["error"]["detail"]["reason"] == "admin_secret_missing"


def test_the_deletion_records_need_the_admin_secret(access_client):
    response = access_client.get("/api/admin/deletions")
    assert response.status_code == 503
    assert response.get_json()["error"]["detail"]["reason"] == "admin_secret_missing"
