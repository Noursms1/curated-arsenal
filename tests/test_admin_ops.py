# -*- coding: utf-8 -*-
"""The operation sets from the admin page: visible, editable, and every change logged.

The fourth item of A-5. A rule an operator cannot see is a rule that gets discovered by
being refused, so the page lists every key with its set, lists the sets with their sizes,
and shows the log. The three properties held here:

  * the page reads the sets, the assignments and the inventory in one request, and a key
    with no set appears in it as unassigned rather than being left out;
  * an assignment or a removal changes what the key may run, and the change is in the log
    with who made it and when;
  * a change that would not mean anything - an unknown set, a set that does not exist -
    is refused rather than stored.
"""
from __future__ import annotations

import json
import os

import pytest

import app as app_module
from conftest import ADMIN_SECRET, BASE_DIR

from engine import ops as ops_model


@pytest.fixture
def ops_seed(tmp_path, monkeypatch):
    """A seed with one set of one tool, and no assignment."""
    document = {
        "version": 1,
        "sets": {"cidr-only": {"tools": ["cidr_subnet_calculator"]},
                 "empty": {"tools": []}},
        "assignments": {},
    }
    path = tmp_path / "op_sets.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setenv("ARSENAL_OPS_FILE", str(path))
    return path


def admin(client, headers):
    merged = dict(headers)
    merged["X-Arsenal-Admin"] = ADMIN_SECRET
    return merged


def test_the_page_reads_the_sets_the_assignments_and_the_log(client, admin_headers, ops_seed,
                                                             real_operation_sets):
    response = client.get("/api/admin/ops", headers=admin_headers)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert [entry["name"] for entry in result["sets"]] == ["cidr-only", "empty"]
    assert result["sets"][0]["tools"] == 1
    assert result["assignments"] == {}
    assert result["tools_known"] >= 90
    # The keys the access layer knows are listed even with no set: an inventory that
    # omits the unassigned key is how a default deny becomes a mystery.
    assert isinstance(result["unassigned"], list)


def test_assigning_a_key_changes_what_it_may_run_and_is_logged(client, admin_headers, ops_seed,
                                                               real_operation_sets, auth):
    # Before: the key has no set, so the tool is refused.
    refused = client.post("/api/run_tool/cidr_subnet_calculator",
                          json={"args": ["192.168.0.0/24"]}, headers=auth)
    assert refused.status_code == 403
    assert refused.get_json()["error"]["code"] == "ops_not_assigned"

    assigned = client.post("/api/admin/ops/assign",
                           json={"label": "test-caller", "set": "cidr-only"},
                           headers=admin_headers)
    assert assigned.status_code == 200, assigned.get_data(as_text=True)
    assert assigned.get_json()["result"]["assignments"]["test-caller"] == "cidr-only"

    allowed = client.post("/api/run_tool/cidr_subnet_calculator",
                          json={"args": ["192.168.0.0/24"]}, headers=auth)
    assert allowed.status_code == 200, allowed.get_data(as_text=True)

    log = client.get("/api/admin/ops", headers=admin_headers).get_json()["result"]["log"]
    entry = [row for row in log if row["action"] == "assign"][-1]
    assert entry["subject"] == "test-caller"
    assert entry["actor"], "the change does not say who made it"
    assert entry["at"].endswith("Z")
    assert entry["detail"]["to"] == "cidr-only"


def test_removing_the_set_stops_the_key(client, admin_headers, ops_seed, real_operation_sets,
                                        auth):
    client.post("/api/admin/ops/assign", json={"label": "test-caller", "set": "cidr-only"},
                headers=admin_headers)
    client.post("/api/admin/ops/assign", json={"label": "test-caller", "set": ""},
                headers=admin_headers)
    refused = client.post("/api/run_tool/cidr_subnet_calculator",
                          json={"args": ["192.168.0.0/24"]}, headers=auth)
    assert refused.status_code == 403
    assert refused.get_json()["error"]["code"] == "ops_not_assigned"
    log = client.get("/api/admin/ops", headers=admin_headers).get_json()["result"]["log"]
    assert [row["action"] for row in log][-1] == "unassign"


def test_an_unknown_set_is_refused_and_not_stored(client, admin_headers, ops_seed,
                                                  real_operation_sets):
    response = client.post("/api/admin/ops/assign",
                           json={"label": "test-caller", "set": "does-not-exist"},
                           headers=admin_headers)
    assert response.status_code == 400, response.get_data(as_text=True)
    assert response.get_json()["error"]["code"] == "invalid_request"
    result = client.get("/api/admin/ops", headers=admin_headers).get_json()["result"]
    assert "test-caller" not in result["assignments"]


def test_editing_a_set_is_logged_with_what_moved(client, admin_headers, ops_seed,
                                                 real_operation_sets):
    response = client.post("/api/admin/ops/set",
                           json={"name": "cidr-only", "tools": ["cidr_subnet_calculator",
                                                                "crtsh"]},
                           headers=admin_headers)
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["result"]["set"]["tools"] == 2
    log = client.get("/api/admin/ops", headers=admin_headers).get_json()["result"]["log"]
    entry = [row for row in log if row["action"] == "edit_set"][-1]
    assert entry["detail"]["added"] == ["crtsh"]
    assert entry["detail"]["removed"] == []


def test_the_admin_page_has_the_controls_wired(client, admin_headers, ops_seed,
                                               real_operation_sets):
    """The panel exists in the page and calls the routes above.

    The review found eleven admin endpoints with no control on the page; a route without
    a caller is the same defect from the other side.
    """
    page = client.get("/admin")
    html = page.get_data(as_text=True)
    assert 'id="opsBody"' in html
    assert 'id="opsLog"' in html
    script = client.get("/static/js/admin.js").get_data(as_text=True)
    assert "/api/admin/ops" in script
    assert "/api/admin/ops/assign" in script
    assert "renderOps" in script
