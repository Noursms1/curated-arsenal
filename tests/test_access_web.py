# -*- coding: utf-8 -*-
"""The HTTP side: the public form, the admin view, and what a caller sees.

The form must never be able to start a scan, the admin view must be useless
without the secret, and a suspension must bite on the very next request.
"""
from __future__ import annotations

import json

from conftest import ADMIN_SECRET, TEST_KEY


def form_body(**overrides):
    body = {
        "name": "Ada Lovelace",
        "email": "ada@example.test",
        "use_case": "Recon on domains I own, and on two programs I am a member of.",
    }
    body.update(overrides)
    return body


# ---------------------------------------------------------------- the form
def test_the_form_page_is_public(access_client):
    response = access_client.get("/request-access")
    assert response.status_code == 200
    assert b"Request access" in response.data


def test_a_request_is_accepted_without_a_key(access_client, access):
    response = access_client.post("/api/access/request", json=form_body())
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "ok"
    assert payload["result"] == {"received": True}
    assert len(access.list_requests()) == 1


def test_the_answer_says_nothing_about_who_asked(access_client):
    first = access_client.post("/api/access/request", json=form_body())
    second = access_client.post("/api/access/request", json=form_body())
    assert first.get_json()["result"] == second.get_json()["result"]
    assert "ada@example.test" not in first.get_data(as_text=True)
    assert "request_id" not in json.dumps(first.get_json())


def test_a_request_can_never_start_a_tool(access_client, monkeypatch):
    def explode(*args, **kwargs):
        raise AssertionError("the access form started a tool")

    monkeypatch.setattr("engine.runner.run_tool", explode)
    monkeypatch.setattr("engine.runner.run_tool_async", explode, raising=False)
    response = access_client.post("/api/access/request", json=form_body())
    assert response.status_code == 200


def test_a_request_issues_no_key(access_client, access):
    access_client.post("/api/access/request", json=form_body())
    callers = access.list_callers()
    assert [row["label"] for row in callers] == ["test-caller", "retired-caller"] or len(callers) == 2
    assert all(row["status"] != "pending" for row in callers)


def test_the_form_is_rate_limited(access_client):
    statuses = [
        access_client.post("/api/access/request", json=form_body(email="ada%d@example.test" % index)).status_code
        for index in range(6)
    ]
    assert statuses[:5] == [200] * 5
    assert statuses[5] == 429


def test_a_bad_form_request_is_a_400(access_client):
    response = access_client.post("/api/access/request", json=form_body(email="not-an-email"))
    assert response.status_code == 400
    payload = response.get_json()
    assert payload["error"]["code"] == "invalid_request"
    assert payload["error"]["detail"]["reason"] == "invalid_email"


# ---------------------------------------------------------------- admin gate
def test_the_admin_view_is_off_without_a_secret(access_client):
    response = access_client.get("/api/admin/requests")
    assert response.status_code == 503
    assert response.get_json()["error"]["detail"]["reason"] == "admin_secret_missing"


def test_a_wrong_secret_is_refused(access_client, admin_secret):
    response = access_client.get(
        "/api/admin/requests", headers={"X-Arsenal-Admin": "x" * len(admin_secret)}
    )
    assert response.status_code == 401
    assert response.get_json()["error"]["detail"]["reason"] == "admin_secret_wrong"


def test_a_short_secret_leaves_the_admin_view_off(access_client, monkeypatch):
    monkeypatch.setenv("ARSENAL_ADMIN_SECRET", "too-short")
    response = access_client.get(
        "/api/admin/requests", headers={"X-Arsenal-Admin": "too-short"}
    )
    assert response.status_code == 503


def test_the_admin_page_holds_no_data_or_secret(access_client, admin_headers):
    access_client.post("/api/access/request", json=form_body())
    response = access_client.get("/admin")
    assert response.status_code == 200
    text = response.get_data(as_text=True)
    assert ADMIN_SECRET not in text
    assert "ada@example.test" not in text


# ---------------------------------------------------------------- admin work
def test_the_admin_view_lists_requests_and_callers(access_client, admin_headers):
    access_client.post("/api/access/request", json=form_body())
    requests = access_client.get("/api/admin/requests", headers=admin_headers).get_json()
    assert requests["result"]["total"] == 1
    assert requests["result"]["pending"] == 1
    assert requests["result"]["requests"][0]["email"] == "ada@example.test"
    callers = access_client.get("/api/admin/callers", headers=admin_headers).get_json()
    labels = [row["label"] for row in callers["result"]["callers"]]
    assert "test-caller" in labels
    assert "sha256" not in json.dumps(callers)


def test_approval_returns_a_key_once_and_the_key_works(access_client, admin_headers):
    access_client.post("/api/access/request", json=form_body())
    request_id = access_client.get("/api/admin/requests", headers=admin_headers).get_json()[
        "result"
    ]["requests"][0]["id"]
    approved = access_client.post(
        "/api/admin/requests/%s/approve" % request_id,
        headers=admin_headers,
        json={"label": "ada", "plan": "free"},
    )
    assert approved.status_code == 200
    result = approved.get_json()["result"]
    key = result["key"]
    assert result["caller"]["label"] == "ada"
    assert result["key_shown_once"] is True
    assert approved.headers.get("Cache-Control") == "no-store"

    whoami = access_client.get("/api/whoami", headers={"X-Arsenal-Key": key})
    assert whoami.status_code == 200
    assert whoami.get_json()["result"]["key_label"] == "ada"

    listing = access_client.get("/api/admin/callers", headers=admin_headers).get_data(as_text=True)
    assert key not in listing
    assert "sha256" not in listing


def test_suspension_bites_on_the_next_request(access_client, admin_headers):
    access_client.post("/api/access/request", json=form_body())
    request_id = access_client.get("/api/admin/requests", headers=admin_headers).get_json()[
        "result"
    ]["requests"][0]["id"]
    approved = access_client.post(
        "/api/admin/requests/%s/approve" % request_id,
        headers=admin_headers,
        json={"label": "ada"},
    ).get_json()["result"]
    key = approved["key"]
    caller_id = approved["caller"]["id"]
    assert access_client.get("/api/whoami", headers={"X-Arsenal-Key": key}).status_code == 200

    suspended = access_client.post(
        "/api/admin/callers/%s/suspend" % caller_id, headers=admin_headers
    )
    assert suspended.status_code == 200
    refused = access_client.get("/api/whoami", headers={"X-Arsenal-Key": key})
    assert refused.status_code == 403
    assert refused.get_json()["error"]["detail"]["reason"] == "caller_suspended"

    access_client.post("/api/admin/callers/%s/reactivate" % caller_id, headers=admin_headers)
    assert access_client.get("/api/whoami", headers={"X-Arsenal-Key": key}).status_code == 200


def test_the_plan_can_be_changed_from_the_admin_view(access_client, admin_headers):
    moved = access_client.post(
        "/api/admin/callers/test-caller/plan", headers=admin_headers, json={"plan": "team"}
    )
    assert moved.status_code == 200
    assert moved.get_json()["result"]["caller"]["plan"] == "team"
    session = access_client.get("/api/admin/session", headers=admin_headers).get_json()
    assert [plan["id"] for plan in session["result"]["plans"]["plans"]] == ["free", "pro", "team"]


def test_an_unknown_plan_is_refused_over_http(access_client, admin_headers):
    response = access_client.post(
        "/api/admin/callers/test-caller/plan", headers=admin_headers, json={"plan": "platinum"}
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "unknown_plan"


def test_a_plan_ceiling_replaces_the_deployment_limit(access_client, admin_headers):
    access_client.post(
        "/api/admin/callers/test-caller/plan", headers=admin_headers, json={"plan": "pro"}
    )
    statuses = [
        access_client.get("/api/whoami", headers={"X-Arsenal-Key": TEST_KEY}).status_code
        for _ in range(61)
    ]
    assert statuses[-1] == 429
    payload = access_client.get("/api/whoami", headers={"X-Arsenal-Key": TEST_KEY}).get_json()
    assert payload["error"]["detail"]["limit_per_minute"] == 60


def test_a_rejection_is_recorded(access_client, admin_headers):
    access_client.post("/api/access/request", json=form_body())
    request_id = access_client.get("/api/admin/requests", headers=admin_headers).get_json()[
        "result"
    ]["requests"][0]["id"]
    rejected = access_client.post(
        "/api/admin/requests/%s/reject" % request_id,
        headers=admin_headers,
        json={"note": "no"},
    )
    assert rejected.status_code == 200
    assert rejected.get_json()["result"]["request"]["status"] == "rejected"


def test_health_reports_the_access_layer_as_counts_without_callers(access_client):
    payload = access_client.get("/api/health").get_json()["result"]
    # Counts of requests by state, and nothing that names the store, a caller or a plan.
    assert set(payload["access"]) == {"access_requests"}
    assert set(payload["access"]["access_requests"]) == {"pending", "approved", "rejected"}
    assert "ada@example.test" not in json.dumps(payload)
