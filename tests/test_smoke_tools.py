# -*- coding: utf-8 -*-
"""Smoke test per tool: every script must start and fail cleanly.

Each tool is started the way a caller would start it, once:

  * tools that use argparse are asked for --help, which exercises argument
    parsing and the whole import chain without doing any work;
  * everything else is run with no arguments and an empty stdin.

The runs are hermetic. A dead proxy is forced into the environment, so a tool
that tries to reach the network fails at connect time instead of sending
traffic to a third party, and the DNS-dependent tools exit on argument
validation before they resolve anything. Nothing here scans anything.

What this catches: the crtsh class of failure (a missing package), tools that
never start, tools that are silently a no-op, and tools that hang.
"""
from __future__ import annotations

import ast
import glob
import os

import pytest

from engine import runner

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = sorted(glob.glob(os.path.join(BASE_DIR, "data", "scripts", "*.py")))

SMOKE_TIMEOUT = 20

# Nothing leaves the machine: any HTTP client that honours these hits a closed
# local port immediately.
HERMETIC_ENV = {
    "http_proxy": "http://127.0.0.1:9",
    "https_proxy": "http://127.0.0.1:9",
    "HTTP_PROXY": "http://127.0.0.1:9",
    "HTTPS_PROXY": "http://127.0.0.1:9",
    "no_proxy": "",
    "NO_PROXY": "",
    "ALL_PROXY": "",
}


def _source(path):
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _uses_argparse(path):
    try:
        tree = ast.parse(_source(path))
    except SyntaxError:
        return False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import) and any(a.name == "argparse" for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and node.module == "argparse":
            return True
    return False


def _args_for(path):
    return ["--help"] if _uses_argparse(path) else []


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: os.path.basename(p)[:-3])
def test_tool_starts_and_does_not_hang(path):
    result = runner.run_tool(path, _args_for(path), timeout=SMOKE_TIMEOUT, extra_env=HERMETIC_ENV)
    assert result["timed_out"] is False, "%s hung for %ss" % (os.path.basename(path), SMOKE_TIMEOUT)


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: os.path.basename(p)[:-3])
def test_tool_has_no_missing_dependency(path):
    """The failure that started this: a tool dying on a package that is not installed."""
    result = runner.run_tool(path, _args_for(path), timeout=SMOKE_TIMEOUT, extra_env=HERMETIC_ENV)
    assert result["missing_dependency"] is None, "%s needs %s" % (
        os.path.basename(path),
        result["missing_dependency"],
    )
    assert "ModuleNotFoundError" not in result["stderr"], result["stderr"][:400]
    assert "ImportError" not in result["stderr"], result["stderr"][:400]


@pytest.mark.parametrize("path", SCRIPTS, ids=lambda p: os.path.basename(p)[:-3])
def test_tool_produces_output_or_a_clean_error(path):
    args = _args_for(path)
    result = runner.run_tool(path, args, timeout=SMOKE_TIMEOUT, extra_env=HERMETIC_ENV)
    output = (result["stdout"] + result["stderr"]).strip()
    assert output, "%s produced no output at all" % os.path.basename(path)
    if args == ["--help"]:
        assert result["exit_code"] == 0, "%s --help exited %s" % (
            os.path.basename(path),
            result["exit_code"],
        )
    else:
        assert result["exit_code"] is not None


def test_runner_refuses_a_missing_script(tmp_path):
    result = runner.run_tool(str(tmp_path / "nope.py"), [])
    assert result["status"] == "error"
    assert result["error_code"] == "tool_file_missing"


def test_runner_refuses_a_path_argument_outside_the_sandbox(tmp_path, monkeypatch):
    monkeypatch.setenv("ARSENAL_WORK_DIR", str(tmp_path))
    with pytest.raises(runner.ArgError):
        runner.validate_argv(["/etc/passwd"], str(tmp_path))


def test_runner_allows_a_path_argument_inside_the_sandbox(tmp_path):
    target = tmp_path / "sample.bin"
    target.write_bytes(b"x")
    assert runner.validate_argv([str(target)], str(tmp_path)) == [str(target)]


def test_runner_rejects_control_characters():
    with pytest.raises(runner.ArgError):
        runner.validate_argv(["a\x00b"])


def test_runner_rejects_too_many_arguments():
    with pytest.raises(runner.ArgError):
        runner.validate_argv(["x"] * 40)


def test_runner_does_not_leak_the_api_key_into_the_child(tmp_path, monkeypatch):
    monkeypatch.setenv("ARSENAL_API_KEY", "secret-value-that-must-not-leak-0123")
    env = runner.build_env(str(tmp_path))
    assert "ARSENAL_API_KEY" not in env
    assert all("secret-value" not in value for value in env.values())


def test_runner_reports_a_missing_dependency_cleanly(tmp_path):
    script = tmp_path / "needs_a_module.py"
    script.write_text("import module_that_does_not_exist\n", encoding="utf-8")
    monkeypatch_env = {"PYTHONPATH": ""}
    result = runner.run_tool(str(script), [], timeout=20, extra_env=monkeypatch_env)
    assert result["missing_dependency"] == "module_that_does_not_exist"
    assert result["error_code"] == "dependency_missing"
