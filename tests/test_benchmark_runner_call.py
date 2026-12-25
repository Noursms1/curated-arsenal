# -*- coding: utf-8 -*-
"""The benchmark's own call path, walked: the runner is reached with a scope list.

The defect this file exists for shipped green. `scripts/benchmark.py:338` read
`net_guard.PLAN_LIST` and the module never imported `net_guard`, so every sample in a real
measurement raised `NameError` at the moment the runner was called - and the whole test
suite passed, because nothing walked that line: the tests that measure monkeypatch the
runner, and the tests that call the runner do not go through `run_one`.

So these tests walk it, with the runner replaced by a stub that records what it was handed.
They do not execute a tool and they do not touch the network: the question is only whether
`run_one` reaches the call with the arguments the plan named, and whether the default it
falls back to resolves at all.
"""
from __future__ import annotations

import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from engine import net_guard  # noqa: E402

import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "benchmark_under_test", os.path.join(BASE_DIR, "scripts", "benchmark.py"))
benchmark = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(benchmark)


def _stub_runner(monkeypatch, payload):
    """Replace the runner with a stub that records the call and returns a report."""
    calls = []

    def fake(script, argv, timeout=None, scope_hosts=None, scope_list_name=None,
             expected_hosts=None):
        calls.append({"script": script, "argv": argv, "timeout": timeout,
                      "scope_hosts": scope_hosts, "scope_list_name": scope_list_name,
                      "expected_hosts": expected_hosts})
        return {"stdout": payload, "stderr": "", "exit_code": 0, "connections": 1,
                "guard": []}

    monkeypatch.setattr(benchmark.runner, "run_tool", fake)
    return calls


REPORT = ('{"status": "green", "findings": [], "requests_sent": 1, '
          '"summary": "nothing to report"}')


def test_run_one_reaches_the_runner_with_the_scope_list_it_was_given(monkeypatch):
    """The line that raised: `run_one` passes the scope list through to the runner.

    With a scope list named, the runner is handed that name. This is the call that raised
    `NameError: name 'net_guard' is not defined` for all 54 samples of the 2026-12-25 run,
    and it raises nothing now.
    """
    calls = _stub_runner(monkeypatch, REPORT)
    result = benchmark.run_one("xss_reflected", "http://127.0.0.1:1/reflect?q=1", 5,
                               scope_hosts=["127.0.0.1"], expected_hosts=["127.0.0.1"],
                               scope_list_name="a-plan-list")
    assert len(calls) == 1
    assert calls[0]["scope_list_name"] == "a-plan-list"
    assert calls[0]["scope_hosts"] == ["127.0.0.1"]
    assert calls[0]["expected_hosts"] == ["127.0.0.1"]
    assert "NameError" not in str(result.get("reason") or "")


def test_run_one_falls_back_to_the_net_guard_plan_list_and_it_resolves(monkeypatch):
    """The default is `net_guard.PLAN_LIST`, which has to exist in this module's namespace.

    This is the half of the defect a stub cannot hide: the fallback is evaluated even when
    the caller passes nothing, so the name has to resolve to the engine's own list.
    """
    calls = _stub_runner(monkeypatch, REPORT)
    result = benchmark.run_one("xss_reflected", "http://127.0.0.1:1/reflect?q=1", 5)
    assert len(calls) == 1
    assert calls[0]["scope_list_name"] == net_guard.PLAN_LIST
    assert isinstance(calls[0]["scope_list_name"], str) and calls[0]["scope_list_name"]
    assert "NameError" not in str(result.get("reason") or "")


def test_the_module_imports_the_net_guard_it_names():
    """A one-line check with the whole failure in it: the name the call path uses is bound."""
    assert getattr(benchmark, "net_guard", None) is net_guard
