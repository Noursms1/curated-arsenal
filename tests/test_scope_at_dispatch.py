# -*- coding: utf-8 -*-
"""The scope check at the dispatch point: a target outside the list is refused by name.

The pipeline debt was that a run could start with nothing holding during it. Two halves
close it: the site passes the hosts its plan names (`engine.pipeline.scope_hosts_for`,
tested in `test_route_scope.py`), and the dispatch point refuses a run whose host is not
on the list it was handed, or which names a host and was handed none.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from flask import g

import app as app_module
from engine.security import ApiDenied


def dispatch(tool_id, argv, scope_hosts):
    with app_module.app.test_request_context("/"):
        g.api_call = SimpleNamespace(key_label="test-caller")
        return app_module._run_one({"id": tool_id}, list(argv), scope_hosts=scope_hosts)


def test_a_host_outside_the_list_is_refused_by_name():
    with pytest.raises(ApiDenied) as denied:
        dispatch("crtsh", ["https://elsewhere.test/x"], ["in-scope.test"])
    assert denied.value.code == "scope_not_approved"
    assert "elsewhere.test" in denied.value.message
    assert denied.value.detail["outside"] == ["elsewhere.test"]


def test_a_network_run_handed_no_list_is_refused():
    with pytest.raises(ApiDenied) as denied:
        dispatch("crtsh", ["in-scope.test"], None)
    assert denied.value.code == "scope_not_approved"
    assert denied.value.detail["hosts"] == ["in-scope.test"]


def test_an_offline_tool_has_nothing_to_place_on_a_list(monkeypatch):
    calls = []
    monkeypatch.setattr(app_module.runner, "run_tool",
                        lambda script, argv, **kwargs: calls.append(kwargs) or {"status": "ok"})
    monkeypatch.setattr(app_module, "registry",
                        lambda: SimpleNamespace(script_path=lambda tool: "/tmp/x.py"))
    result = dispatch("cidr_subnet_calculator", ["192.168.0.0/24"], None)
    assert result["status"] == "ok"
    assert calls
