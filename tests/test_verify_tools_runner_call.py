# -*- coding: utf-8 -*-
"""`verify_tools` reaches the runner with a scope list, and the list is the fixture host.

The defect this file exists for: `run_one` called `runner.run_tool` with no `scope_hosts` at
all, while the fixtures it verifies against are served on loopback. A call that passes nothing
is a call the guard refuses every connection for - so a network tool verified by this script
read as "broken" when the guard was doing exactly what it was told. Nothing caught it because
no test walked that line: the runner was always stubbed at a level above it.

These tests walk it. They do not execute a tool and they do not touch the network: the question
is only whether `run_one` reaches the call with a scope list, and whether the list is the host
the fixtures are actually bound to.
"""
from __future__ import annotations

import importlib.util
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from engine import net_guard  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "verify_tools_under_test", os.path.join(BASE_DIR, "scripts", "verify_tools.py"))
verify_tools = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(verify_tools)


TOOL = {"id": "crtsh", "file_path": "data/scripts/crtsh.py", "version": "1.0.0"}


def _stub_runner(monkeypatch, payload):
    calls = []

    def fake(script, argv, timeout=None, scope_hosts=None, scope_list_name=None, **kwargs):
        calls.append({"script": script, "argv": argv, "scope_hosts": scope_hosts,
                      "scope_list_name": scope_list_name})
        return dict(payload)

    monkeypatch.setattr(verify_tools.runner, "run_tool", fake)
    return calls


def test_the_run_reaches_the_runner_with_the_fixture_host_as_its_scope(monkeypatch):
    calls = _stub_runner(monkeypatch, {"status": "ok", "stdout": "{}", "exit_code": 0,
                                       "timed_out": False, "duration_ms": 1})
    verify_tools.run_one(TOOL, {"argv": ["{{target}}"]}, {"{{target}}": "http://127.0.0.1:1/"},
                         [verify_tools.FIXTURE_HOST])
    assert calls, "the runner was never reached"
    assert calls[0]["scope_hosts"] == [verify_tools.FIXTURE_HOST]
    assert calls[0]["scope_list_name"] == net_guard.TARGET_LIST


def test_the_fixture_host_is_the_host_the_targets_bind():
    """The list is not a literal typed twice: it is the host the servers bind."""
    source = open(os.path.join(BASE_DIR, "scripts", "verify_tools.py"), encoding="utf-8").read()
    assert 'ThreadingHTTPServer(("127.0.0.1", 0)' in source
    assert verify_tools.FIXTURE_HOST == "127.0.0.1", (
        "the fixtures bind 127.0.0.1 and the scope list has to name the same host")


def test_a_retry_after_a_timeout_is_scoped_the_same_way(monkeypatch):
    calls = _stub_runner(monkeypatch, {"status": "ok", "stdout": "{}", "exit_code": 0,
                                       "timed_out": True, "duration_ms": 1})
    verify_tools.run_one(TOOL, {"argv": ["{{target}}"]}, {"{{target}}": "http://127.0.0.1:1/"},
                         [verify_tools.FIXTURE_HOST])
    assert len(calls) == 2, "the timed-out run was not retried alone"
    assert all(call["scope_hosts"] == [verify_tools.FIXTURE_HOST] for call in calls)
