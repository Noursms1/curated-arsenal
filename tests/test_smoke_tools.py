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
import warnings

import pytest

from engine import runner

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# A leading underscore marks a shared module the tools import (_contract.py),
# not a tool: it has no entry point and prints nothing on its own.
SCRIPTS = sorted(
    path for path in glob.glob(os.path.join(BASE_DIR, "data", "scripts", "*.py"))
    if not os.path.basename(path).startswith("_")
)

SMOKE_TIMEOUT = 20

# The recorded-spec run below starts real tools, so a tool that waits on its own
# retry loop is competing with the pool. At 8s and a pool of 8 a tool could miss
# the budget on one run and pass in isolation and on the next two, which makes a
# green suite untrustworthy in exactly the way a false clean result does. The
# budget is now wide enough that contention cannot plausibly trip it, the pool is
# smaller, and a miss is re-run alone so the report can say which it was.
SPEC_TIMEOUT = 30
SPEC_POOL = 4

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


# --------------------------------------------------------------------------
# The recorded spec: what the catalogue says each tool is run with
# --------------------------------------------------------------------------
def _spec():
    import json
    path = os.path.join(BASE_DIR, "data", "tool_tests.json")
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)["tools"]


SPEC = _spec()
PH = {
    "{target}": "http://127.0.0.1:9/",
    "{graphql}": "http://127.0.0.1:9/graphql",
    "{search}": "http://127.0.0.1:9/search?q=test",
    "{redirect}": "http://127.0.0.1:9/redirect?next=/page",
    "{admin}": "http://127.0.0.1:9/admin",
    "{target_https}": "https://127.0.0.1:9/",
    "{host}": "127.0.0.1",
    "{port}": "9",
    "{https_port}": "9",
    "{sandbox}": "",
}
# Tools that answer only after their own retry loop gives up are covered by the
# start check above; running them here would only add their timeout.
RETRYING = {"crtsh", "subenum", "subenum1", "certificate_transparency_v11",
            "subdomain_enum", "subdomain_enumeration_v2"}
# Old ids kept as aliases: the file is the canonical tool's, already covered.
ALIASES = {"wallte", "ipv6_range_scanner", "ipv6_port_scanner"}
SPEC_CASES = sorted(t for t, e in SPEC.items()
                    if e.get("status") != "untested"
                    and t not in RETRYING and t not in ALIASES)


def _expand(token, sandbox):
    token = PH.get(token, token)
    for name, value in {
        "{sample}": "sample.txt", "{bin}": "sample.bin", "{html}": "sample.html",
        "{js}": "sample.js", "{json}": "sample.json", "{csv}": "sample.csv",
        "{rule}": "rule.yar", "{sol}": "sample.sol", "{wordlist}": "wordlist.txt",
        "{jwt}": "token.jwt",
    }.items():
        if token == name:
            path = os.path.join(sandbox, value)
            if not os.path.exists(path):
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write("test\n")
            return path
    return token


def test_every_tool_runs_with_its_recorded_spec():
    """Each tool is started the way the catalogue says it is, hermetically.

    Nothing here needs the result to be a success: a tool that needs a network
    or a credential is expected to stop cleanly. What must not happen is a
    hang, a crash on import, or a scan of something that is not ours. The runs
    go through a small thread pool because a few tools wait on their own
    retry loops before giving up.
    """
    import concurrent.futures

    sandbox = runner.work_dir()

    def run(script, argv, stdin_data):
        return runner.run_tool(
            script, argv, timeout=SPEC_TIMEOUT, extra_env=HERMETIC_ENV,
            stdin_data=stdin_data,
        )

    def one(tool_id):
        entry = SPEC[tool_id]
        script = os.path.join(BASE_DIR, "data", "scripts", tool_id + ".py")
        if not os.path.isfile(script):
            return tool_id, "no script on disk", ""
        argv = [_expand(token, sandbox) for token in (entry.get("argv") or [])]
        stdin_data = (entry.get("stdin") or "").replace("{jwt_token}", "a.b.c")
        result = run(script, argv, stdin_data)
        if result["timed_out"]:
            # A miss under a pool is not the same as a hang. Run it once more with
            # the machine to itself and let the result decide.
            alone = run(script, argv, stdin_data)
            if alone["timed_out"]:
                return tool_id, ("did not finish in %ss with the machine to itself: a "
                                 "genuine hang" % SPEC_TIMEOUT), ""
            return tool_id, None, (
                "%s exceeded the %ss budget under a pool of %d but finished alone in "
                "%sms; harness contention, not the tool"
                % (tool_id, SPEC_TIMEOUT, SPEC_POOL, alone.get("duration_ms")))
        if result["missing_dependency"]:
            return tool_id, "needs %s" % result["missing_dependency"], ""
        return tool_id, None, ""

    problems = []
    contended = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=SPEC_POOL) as pool:
        for tool_id, problem, note in pool.map(one, SPEC_CASES):
            if problem:
                problems.append("%s: %s" % (tool_id, problem))
            if note:
                contended.append(note)
    for note in contended:
        warnings.warn(note)
    assert not problems, "tools did not start cleanly:\n" + "\n".join(problems)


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
