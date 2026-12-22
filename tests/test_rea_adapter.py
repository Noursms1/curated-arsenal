# -*- coding: utf-8 -*-
"""The REA wrapper: the gate, proved with a server that speaks the protocol.

REA is not installed here and this repository does not install it, so what can be
proved today is everything except REA's own analysis:

  * the wrapper refuses when the distribution is absent, at the wrong version, or
    when the server that answers reports a version other than the pinned one;
  * it refuses a provider that is not Ghidra, an HTTP transport, and a capability
    outside the two the owner scoped - before a server is started, in the first
    two cases;
  * it reads the server's own tool list at the handshake and refuses to call a
    capability the server does not advertise, naming what it does advertise;
  * the whole session is proven against a stand-in server written here: a Python
    package laid out the way an installed distribution is, with the same console
    script entry point, answering the same JSON-RPC frames over the same pipes. The
    stand-in is what proves the transport, the framing, the attribution and the
    refusals; it proves nothing about REA, and the payload says so.
  * a server that never answers is stopped at the wrapper's own clock.

The answer is recorded as a claim with `confidence: tentative` and a `claims` field
that names the comparison that would make it evidence. That comparison - REA's
recovered functions against `elf_surface`'s symbol map - needs the real server and
a provider licence, and it is the one step this file cannot take.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))

import re_fixtures  # noqa: E402
from engine import runner  # noqa: E402

TOOL = os.path.join(BASE_DIR, "data", "scripts", "rea_adapter.py")

# A stand-in for the MCP server REA ships: same entry point, same framing, the
# answers written here. `BEHAVIOUR` is substituted per test.
STUB = '''"""A stand-in MCP server over stdio, for the wrapper's tests only."""
import json
import sys
import time

BEHAVIOUR = "__BEHAVIOUR__"
PROTOCOL = "2024-11-05"
VERSION = "__VERSION__"
TOOLS = ["disassemble", "reassemble"]


def main():
    if BEHAVIOUR == "silent":
        time.sleep(600)
        return 0
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError:
            continue
        method = message.get("method")
        if method is None:
            continue
        if method == "initialize":
            answer = {
                "protocolVersion": "2025-03-26" if BEHAVIOUR == "wrong_protocol" else PROTOCOL,
                "capabilities": {},
                "serverInfo": {"name": "rea-agents",
                               "version": "7.1.0" if BEHAVIOUR == "wrong_version" else VERSION},
            }
        elif method == "tools/list":
            tools = list(TOOLS)
            if BEHAVIOUR == "missing_tool":
                tools = ["run_process"]
            if BEHAVIOUR == "extra_tools":
                tools = tools + ["run_process", "push_to_device"]
            answer = {"tools": [{"name": name, "description": name} for name in tools]}
        elif method == "tools/call":
            if BEHAVIOUR == "malformed":
                sys.stdout.write("this is not json\\n")
                sys.stdout.flush()
                continue
            arguments = (message.get("params") or {}).get("arguments") or {}
            answer = {"content": [{"type": "text", "text": "answered %s for %s with %s"
                                   % ((message.get("params") or {}).get("name"),
                                      arguments.get("path"), arguments.get("provider"))}],
                      "isError": False}
        else:
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": message.get("id"),
                                     "result": answer}) + "\\n")
        sys.stdout.flush()
    return 0
'''


def sandbox() -> Path:
    return Path(runner.work_dir())


def binary(name="rea-sample.so") -> Path:
    path = sandbox() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(re_fixtures.build_elf())
    return path


def distribution(root: Path, behaviour="ok", version="7.2.0", name="rea_agents"):
    """A package laid out the way pip lays one out, on PYTHONPATH instead of installed."""
    site = root / "site"
    package = site / name
    package.mkdir(parents=True, exist_ok=True)
    (package / "__init__.py").write_text("", encoding="utf-8")
    (package / "cli.py").write_text(
        STUB.replace("__BEHAVIOUR__", behaviour).replace("__VERSION__", version),
        encoding="utf-8")
    info = site / ("rea_agents-%s.dist-info" % version)
    info.mkdir(exist_ok=True)
    (info / "METADATA").write_text(
        "Metadata-Version: 2.1\nName: rea-agents\nVersion: %s\n" % version, encoding="utf-8")
    (info / "entry_points.txt").write_text(
        "[console_scripts]\nrea-agents = rea_agents.cli:main\n", encoding="utf-8")
    return site


def run(*args, site=None, timeout=90):
    env = {"PYTHONPATH": str(site)} if site else None
    return runner.run_tool(TOOL, [str(a) for a in args], timeout=timeout, extra_env=env)


def document(result):
    assert result["exit_code"] == 0, result["stdout"] + result["stderr"]
    body = json.loads(result["stdout"])
    assert body["status"] == "completed", body
    return body


def refused(result):
    assert result["exit_code"] == 2, result["stdout"] + result["stderr"]
    body = json.loads(result["stdout"])
    assert body["status"] == "refused", body
    return body["refusal"]


# --------------------------------------------------------------------------
# The session, over the protocol
# --------------------------------------------------------------------------

def test_an_answer_travels_the_pinned_protocol_and_is_attributed(tmp_path):
    site = distribution(tmp_path)
    path = binary()
    body = document(run("--binary", path, "--program", "acme-h1", "--json", site=site))
    results = body["results"]
    assert results["package"]["version"] == "7.2.0"
    assert results["package"]["installed"] is True
    assert results["protocol"]["version"] == "2024-11-05"
    assert results["protocol"]["transport"] == "stdio"
    assert results["provider"] == "ghidra"
    assert results["capability"] == "disassemble"
    assert results["program"] == "acme-h1"
    assert results["binary"]["sha256"] == __import__("hashlib").sha256(path.read_bytes()).hexdigest()
    assert "answered disassemble" in results["answer"]
    assert str(path) in results["answer"], "the server was given the path this run confined"
    assert "ghidra" in results["answer"], "the provider was passed explicitly"
    assert results["advertised_tools"] == ["disassemble", "reassemble"]
    assert results["outside_the_allow_list"] == []


def test_the_answer_is_recorded_as_a_claim_not_as_evidence(tmp_path):
    site = distribution(tmp_path)
    body = document(run("--binary", binary(), "--program", "acme-h1", "--json", site=site))
    assert body["findings"], "the answer is carried as a finding"
    finding = body["findings"][0]
    assert finding["confidence"] == "tentative"
    assert "not a proof" in body["results"]["claims"]
    assert "elf_surface" in finding["remediation"]


def test_a_capability_the_server_does_not_advertise_is_refused_by_name(tmp_path):
    site = distribution(tmp_path, behaviour="missing_tool")
    refusal = refused(run("--binary", binary(), "--program", "acme-h1", "--json", site=site))
    assert refusal["class"] == "tool_not_permitted"
    assert "does not advertise 'disassemble'" in refusal["detail"]
    assert "run_process" in refusal["detail"], "the refusal says what the server does offer"


def test_a_server_advertising_more_than_the_allow_list_still_answers_only_the_allow_list(tmp_path):
    site = distribution(tmp_path, behaviour="extra_tools")
    body = document(run("--binary", binary(), "--program", "acme-h1", "--json", site=site))
    assert body["results"]["outside_the_allow_list"] == ["push_to_device", "run_process"]
    assert body["results"]["capability"] == "disassemble"


def test_a_server_that_never_answers_is_stopped_at_the_wrapper_clock(tmp_path):
    site = distribution(tmp_path, behaviour="silent")
    result = run("--binary", binary(), "--program", "acme-h1", "--timeout", "2", "--json", site=site)
    refusal = refused(result)
    assert refusal["class"] == "server_error"
    assert "did not answer" in refusal["detail"]


def test_a_frame_that_is_not_json_is_refused_rather_than_read_as_an_answer(tmp_path):
    site = distribution(tmp_path, behaviour="malformed")
    refusal = refused(run("--binary", binary(), "--program", "acme-h1", "--timeout", "3", "--json", site=site))
    assert refusal["class"] == "server_error"


# --------------------------------------------------------------------------
# The admission conditions, one test each
# --------------------------------------------------------------------------

def test_an_absent_distribution_is_refused_and_nothing_is_installed():
    path = binary()
    refusal = refused(run("--binary", path, "--program", "acme-h1", "--json"))
    assert refusal["class"] == "rea_absent"
    assert "does not install it" in refusal["detail"]


def test_a_distribution_at_another_version_is_refused(tmp_path):
    site = distribution(tmp_path, version="7.1.0")
    refusal = refused(run("--binary", binary(), "--program", "acme-h1", "--json", site=site))
    assert refusal["class"] == "version_mismatch"
    assert "7.1.0" in refusal["detail"] and "7.2.0" in refusal["detail"]


def test_a_server_that_reports_another_version_than_the_distribution_is_refused(tmp_path):
    site = distribution(tmp_path, behaviour="wrong_version")
    refusal = refused(run("--binary", binary(), "--program", "acme-h1", "--json", site=site))
    assert refusal["class"] == "version_mismatch"
    assert "the server that answered reports version" in refusal["detail"]


def test_another_protocol_is_refused(tmp_path):
    site = distribution(tmp_path, behaviour="wrong_protocol")
    refusal = refused(run("--binary", binary(), "--program", "acme-h1", "--json", site=site))
    assert refusal["class"] == "protocol_mismatch"
    assert "2025-03-26" in refusal["detail"]


def test_a_provider_that_is_not_ghidra_is_refused_before_a_server_starts():
    refusal = refused(run("--binary", binary(), "--program", "acme-h1",
                          "--provider", "hopper", "--json"))
    assert refusal["class"] == "provider_not_permitted"
    assert "Ghidra" in refusal["detail"]


def test_an_http_transport_is_refused():
    refusal = refused(run("--binary", binary(), "--program", "acme-h1",
                          "--transport", "http", "--json"))
    assert refusal["class"] == "transport_not_permitted"
    assert "stdio" in refusal["detail"]


def test_a_capability_outside_the_two_that_were_scoped_is_refused():
    refusal = refused(run("--binary", binary(), "--program", "acme-h1",
                          "--tool", "run_process", "--json"))
    assert refusal["class"] == "tool_not_permitted"
    assert "run_process" in refusal["detail"]


def test_a_link_inside_the_sandbox_that_points_outside_it_is_refused_twice():
    """The runner validates the path and the wrapper validates where it really goes.

    Through the runner the path is resolved before the tool starts, so the outer
    gate answers first. The wrapper's own check is what holds if it is ever called
    another way, so it is proved by calling it that way: the same working
    directory, the same argument, and the tool itself refusing.
    """
    link = sandbox() / "outside-link"
    if link.exists() or link.is_symlink():
        link.unlink()
    link.symlink_to("/etc/hostname")

    with pytest.raises(runner.ArgError):
        run("--binary", link, "--program", "acme-h1", "--json")

    import subprocess
    result = subprocess.run([sys.executable, TOOL, "--binary", str(link),
                             "--program", "acme-h1", "--json"],
                            cwd=str(sandbox()), capture_output=True, text=True, timeout=60)
    assert result.returncode == 2, result.stdout + result.stderr
    body = json.loads(result.stdout)
    assert body["refusal"]["class"] == "not_a_local_file"
    assert "outside this run's sandbox" in body["refusal"]["detail"]


def test_a_missing_binary_is_refused():
    refusal = refused(run("--binary", sandbox() / "no-such-binary", "--program", "acme-h1", "--json"))
    assert refusal["class"] == "not_a_local_file"


def test_a_binary_over_the_limit_is_refused():
    big = sandbox() / "huge-binary"
    with open(big, "wb") as handle:
        handle.truncate(600 * 1024 * 1024)
    refusal = refused(run("--binary", big, "--program", "acme-h1", "--json"))
    assert refusal["class"] == "unreadable"


def test_the_wrapper_installs_nothing_and_reaches_nothing():
    """The two things a wrapper can do that would make the gate worthless."""
    source = Path(TOOL).read_text(encoding="utf-8")
    for forbidden in ("pip install", "npx", "npm install", "urllib.request", "http.client",
                      "socket.create_connection"):
        assert forbidden not in source, forbidden
    # The one process it starts is the pinned entry point, through this interpreter.
    assert "subprocess.Popen" in source
    assert '"-c"' in source or "'-c'" in source


def test_the_tool_declares_the_classes_it_refuses_under():
    source = Path(TOOL).read_text(encoding="utf-8")
    assert "REFUSAL_CLASSES" in source
    for kind in ("not_a_local_file", "unreadable", "rea_absent", "version_mismatch",
                 "protocol_mismatch", "provider_not_permitted", "tool_not_permitted",
                 "transport_not_permitted", "server_error"):
        assert '"%s"' % kind in source, kind
