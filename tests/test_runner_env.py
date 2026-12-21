# -*- coding: utf-8 -*-
"""The child process must see the same packages this interpreter can import.

The deployed tool failed with "needs the Python package 'requests'" while the
Flask app itself imported fine, because the runner starts the child with an
environment built from scratch: that hid the directory the platform installs
dependencies into. These tests pin both halves of the fix, that the search path
travels and that nothing else from the server's environment does.
"""
from __future__ import annotations

import os
import sys
import textwrap

import pytest

from engine import runner


def test_child_env_carries_every_directory_this_interpreter_imports_from():
    env = runner.build_env("/tmp")
    entries = env["PYTHONPATH"].split(os.pathsep)
    for entry in sys.path:
        if entry and os.path.isdir(entry):
            assert os.path.abspath(entry) in entries, entry


def test_child_env_inherits_no_server_variables(monkeypatch):
    monkeypatch.setenv("ARSENAL_SECRET_FOR_TEST", "leak-me")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "leak-me-too")
    env = runner.build_env("/tmp")
    assert "ARSENAL_SECRET_FOR_TEST" not in env
    assert "HACKERONE_API_TOKEN" not in env
    assert "leak-me" not in "".join(env.values())


def test_the_bootstrap_stays_first_on_the_path(tmp_path):
    bootstrap = {"PYTHONPATH": os.pathsep.join([str(tmp_path), "/engine"])}
    env = runner.build_env(str(tmp_path), bootstrap)
    entries = env["PYTHONPATH"].split(os.pathsep)
    assert entries[0] == str(tmp_path)
    assert entries[1] == "/engine"


def test_a_tool_imports_a_package_that_lives_outside_its_own_directory(tmp_path, monkeypatch):
    """The regression: the package is on this interpreter's path, not the tool's."""
    install_dir = tmp_path / "install"
    package = install_dir / "platformonly"
    package.mkdir(parents=True)
    (package / "__init__.py").write_text("VALUE = 'imported'\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(install_dir))

    script = tmp_path / "tool.py"
    script.write_text("import platformonly\n\nprint(platformonly.VALUE)\n", encoding="utf-8")
    result = runner.run_tool(str(script), [], timeout=30)
    assert result["status"] == "ok", result.get("stderr")
    assert result["stdout"].strip() == "imported"


def test_a_missing_package_names_the_tool_and_the_module(tmp_path):
    script = tmp_path / "widget_scan.py"
    script.write_text("import definitely_not_installed_pkg\n", encoding="utf-8")
    result = runner.run_tool(str(script), [], timeout=30)
    assert result["status"] == "error"
    assert result["error_code"] == "dependency_missing"
    assert result["missing_dependency"] == "definitely_not_installed_pkg"
    assert "widget_scan" in result["message"]
    assert "definitely_not_installed_pkg" in result["message"]
    assert "requirements.txt" in result["message"]


def test_dependency_failure_detail_names_the_tool(profile, client, auth, monkeypatch, declare_tools):
    declare_tools("crtsh")
    from app import runner as app_runner

    monkeypatch.setattr(
        app_runner,
        "run_tool",
        lambda *a, **k: {
            "status": "error",
            "error_code": "dependency_missing",
            "missing_dependency": "requests",
            "message": "Tool 'crtsh' needs the Python package 'requests', which the "
            "server cannot import. Declare it in requirements.txt and redeploy.",
            "exit_code": 1,
            "stdout": "",
            "stderr": "ModuleNotFoundError: No module named 'requests'",
            "duration_ms": 2,
        },
    )
    response = client.post(
        "/api/run_tool/crtsh",
        json={
            "program": "any-program",
            "scope_entry": "example.com",
            "args": ["example.com"],
            "allow_attested": True,
        },
        headers=auth,
    )
    assert response.status_code == 500
    payload = response.get_json()
    assert payload["error"]["code"] == "dependency_missing"
    assert payload["error"]["detail"]["package"] == "requests"
    assert payload["error"]["detail"]["tool_id"] == "crtsh"


# ------------------------------------------- a path on another drive is a refusal
def test_a_path_on_another_drive_is_refused_not_crashed(monkeypatch, tmp_path):
    """Windows: commonpath raises when the two paths share no drive.

    A D:\\ argument is outside the sandbox, so the answer is the same clean
    refusal a path outside the directory gets, not a ValueError reaching the
    request.
    """
    sandbox = str(tmp_path)

    def no_common_prefix(paths):
        raise ValueError("path is on mount 'D:', start on mount 'C:'")

    monkeypatch.setattr(runner.os.path, "commonpath", no_common_prefix)
    with pytest.raises(runner.ArgError) as caught:
        runner._check_path_token(r"D:\work\payload.txt", sandbox)
    assert "Path arguments must stay inside the tool sandbox directory." in str(caught.value)
    # validate_argv is the surface the request actually reaches.
    with pytest.raises(runner.ArgError):
        runner.validate_argv([r"D:\work\payload.txt"], sandbox=sandbox)


def test_a_path_inside_the_sandbox_still_passes(tmp_path):
    sandbox = str(tmp_path)
    inside = os.path.join(sandbox, "work", "out.txt")
    runner._check_path_token(inside, sandbox)
    runner._check_path_token("out=work/out.txt", sandbox)


def test_a_path_outside_the_sandbox_is_still_refused(tmp_path):
    sandbox = os.path.join(str(tmp_path), "sandbox")
    os.makedirs(sandbox, exist_ok=True)
    with pytest.raises(runner.ArgError):
        runner._check_path_token(os.path.join(str(tmp_path), "elsewhere", "x.txt"), sandbox)
