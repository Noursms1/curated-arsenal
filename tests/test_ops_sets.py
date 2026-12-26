# -*- coding: utf-8 -*-
"""Which tools a key may run: an explicit set, and default deny.

The acceptance this file holds:

  * a key with no operation set runs nothing, and the refusal is `ops_not_assigned`
    naming the key, not a run that fails somewhere later;
  * a key runs a tool its set names, and is refused a tool it does not name, as
    `ops_not_allowed` naming the set and the tool;
  * the check sits at the dispatch point, so a route other than /api/run_tool is
    refused by the same rule;
  * a set lists its tools one by one and a wildcard is refused outright;
  * the committed seed assigns the two live keys by name, and the generated
    inventory is current with it;
  * an assignment records who made it and when.
"""
from __future__ import annotations

import json
import os

import pytest

import app as app_module
from conftest import BASE_DIR, PROGRAM, SCOPE_HOST

from engine import ops as ops_model
from engine.access import FileStateStore


def seed(tmp_path, *, assignments, sets=None):
    document = {
        "version": 1,
        "sets": sets or {
            "cidr-only": {"tools": ["cidr_subnet_calculator"]},
            "empty": {"tools": []},
        },
        "assignments": assignments,
    }
    path = tmp_path / "op_sets.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return str(path)


@pytest.fixture
def ops_file(tmp_path, monkeypatch):
    """A seed this test writes, and a store of its own."""
    def _write(assignments, sets=None):
        path = seed(tmp_path, assignments=assignments, sets=sets)
        monkeypatch.setenv("ARSENAL_OPS_FILE", path)
        return path
    return _write


# ---------------------------------------------------------------- the refusals
def test_a_key_with_no_set_runs_nothing(client, auth, real_operation_sets, ops_file, monkeypatch):
    ops_file({})
    response = client.post("/api/run_tool/cidr_subnet_calculator",
                           json={"args": ["192.168.0.0/24"]}, headers=auth)
    assert response.status_code == 403, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "ops_not_assigned"
    assert error["detail"]["key_label"] == "test-caller"
    assert "operation set" in error["message"]


def test_a_key_runs_what_its_set_names(client, auth, real_operation_sets, ops_file):
    ops_file({"test-caller": "cidr-only"})
    response = client.post("/api/run_tool/cidr_subnet_calculator",
                           json={"args": ["192.168.0.0/24"]}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["status"] == "ok"


def test_a_key_is_refused_a_tool_its_set_does_not_name(client, auth, real_operation_sets, ops_file):
    ops_file({"test-caller": "empty"})
    response = client.post("/api/run_tool/cidr_subnet_calculator",
                           json={"args": ["192.168.0.0/24"]}, headers=auth)
    assert response.status_code == 403, response.get_data(as_text=True)
    error = response.get_json()["error"]
    assert error["code"] == "ops_not_allowed"
    assert error["detail"]["set"] == "empty"
    assert error["detail"]["tool_id"] == "cidr_subnet_calculator"


def test_the_check_is_at_the_dispatch_point_not_in_one_route(real_operation_sets, ops_file):
    """The rule lives where a tool is started, so every route inherits it.

    `_run_one` is the one function that starts a registered tool: /api/run_tool, the
    workflow and the smart scan all reach it. Refusing there is refusing on all three,
    which is the property the guard test then walks the call sites for.
    """
    from types import SimpleNamespace

    from flask import g

    from engine.security import ApiDenied

    ops_file({"test-caller": "empty"})
    with app_module.app.test_request_context("/"):
        g.api_call = SimpleNamespace(key_label="test-caller")
        with pytest.raises(ApiDenied) as denied:
            app_module._run_one({"id": "cidr_subnet_calculator"}, ["192.168.0.0/24"])
    assert denied.value.code == "ops_not_allowed"


# ---------------------------------------------------------------- the document
def test_a_wildcard_is_refused_outright():
    with pytest.raises(ops_model.OpsError):
        ops_model.validate({"sets": {"everything": {"tools": ["*"]}}, "assignments": {}})


def test_an_assignment_to_an_unknown_set_is_refused():
    with pytest.raises(ops_model.OpsError):
        ops_model.validate({"sets": {"a": {"tools": ["x"]}},
                            "assignments": {"k": "nope"}})


def test_an_assignment_is_logged_with_who_and_when(tmp_path):
    book = ops_model.Ops(store=FileStateStore(str(tmp_path / "ops.json")),
                         base_dir=BASE_DIR)
    book.assign("someone", "legacy_full_ops", actor="nour", note="the laptop key")
    entries = book.log()
    assert entries[-1]["action"] == "assign"
    assert entries[-1]["actor"] == "nour"
    assert entries[-1]["subject"] == "someone"
    assert entries[-1]["at"].endswith("Z")
    assert entries[-1]["detail"]["to"] == "legacy_full_ops"


def test_editing_a_set_names_what_moved(tmp_path):
    book = ops_model.Ops(store=FileStateStore(str(tmp_path / "ops.json")),
                         base_dir=BASE_DIR)
    book.edit_set("legacy_full_ops", ["cidr_subnet_calculator"], actor="nour")
    entry = book.log()[-1]
    assert entry["action"] == "edit_set"
    assert entry["detail"]["added"] == [], "the tool was already on the set"
    assert len(entry["detail"]["removed"]) > 100
    assert book.sets()["legacy_full_ops"]["tools"] == ["cidr_subnet_calculator"]


# ---------------------------------------------------------------- the migration
def test_the_seed_assigns_the_live_keys_by_name():
    with open(os.path.join(BASE_DIR, "config", "op_sets.json"), encoding="utf-8") as handle:
        document = json.load(handle)
    assignments = document["assignments"]
    # The two active keys, by name. Not a wildcard, not a default.
    assert assignments.get("nour-laptop") == "legacy_full_ops"
    assert assignments.get("nour-phone") == "legacy_full_ops"
    for name, entry in document["sets"].items():
        assert "*" not in entry["tools"], name
    with open(os.path.join(BASE_DIR, "data", "tools.json"), encoding="utf-8") as handle:
        catalogue = json.load(handle)
    tools = catalogue["tools"] if isinstance(catalogue, dict) else catalogue
    assert len(document["sets"]["legacy_full_ops"]["tools"]) == len({t["id"] for t in tools})


def test_the_generated_inventory_is_current():
    import subprocess
    import sys

    result = subprocess.run([sys.executable, os.path.join(BASE_DIR, "scripts", "op_sets.py"),
                             "--check"], capture_output=True, text=True, cwd=BASE_DIR)
    assert result.returncode == 0, result.stdout + result.stderr
