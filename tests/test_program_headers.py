# -*- coding: utf-8 -*-
"""The headers a program requires: validated, installed, and on the wire."""
from __future__ import annotations

import http.server
import os
import threading

import pytest

from engine import program_headers, runner


class _Recorder(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):  # noqa: N802 - required by BaseHTTPRequestHandler
        _Recorder.seen.append(dict(self.headers))
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):  # keep the test output quiet
        return


@pytest.fixture
def local_server():
    _Recorder.seen = []
    server = http.server.HTTPServer(("127.0.0.1", 0), _Recorder)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d/" % server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _write_tool(tmp_path, body):
    path = tmp_path / "tool.py"
    path.write_text(body, encoding="utf-8")
    return str(path)


def test_a_request_cannot_replace_its_own_credential_or_its_host():
    accepted, refused = program_headers.validate(
        {
            "X-Bug-Bounty": "Intigriti-nour",
            "Authorization": "Bearer nope",
            "Host": "elsewhere.example",
            "Content-Length": "1",
        }
    )
    assert accepted == {"X-Bug-Bounty": "Intigriti-nour"}
    assert sorted(refused) == ["Authorization", "Content-Length", "Host"]


def test_no_headers_means_no_patch():
    assert program_headers.install({}) is False
    assert program_headers.env_for({}) == {}


def test_the_required_header_and_user_agent_reach_the_wire_through_urllib(
    tmp_path, local_server
):
    # urllib sends its own User-Agent; the program's value replaces it, because
    # the program made it a condition of testing.
    script = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    result = runner.run_tool(
        script,
        [],
        timeout=30,
        program_headers={
            "User-Agent": "Mozilla/5.0 Intigriti-Researcher/nour",
            "X-Bug-Bounty": "Intigriti-nour",
        },
    )
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert _Recorder.seen
    seen = _Recorder.seen[-1]
    assert seen.get("X-Bug-Bounty") == "Intigriti-nour"
    assert seen.get("User-Agent") == "Mozilla/5.0 Intigriti-Researcher/nour"
    # Exactly one of each, not the tool's value beside the program's.
    assert sum(1 for name in seen if name.lower() == "user-agent") == 1


def test_the_required_header_reaches_the_wire_through_requests(tmp_path, local_server):
    script = _write_tool(
        tmp_path,
        "import requests\n"
        "requests.get(%r, timeout=5)\n" % local_server,
    )
    result = runner.run_tool(
        script, [], timeout=30, program_headers={"X-Bug-Bounty": "Intigriti-nour"}
    )
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert _Recorder.seen[-1].get("X-Bug-Bounty") == "Intigriti-nour"


def test_no_header_without_a_program_requirement(tmp_path, local_server):
    script = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    result = runner.run_tool(script, [], timeout=30)
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert "X-Bug-Bounty" not in _Recorder.seen[-1]


def test_both_kinds_of_header_are_installed_from_one_bootstrap(tmp_path, local_server):
    script = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    result = runner.run_tool(
        script,
        [],
        timeout=30,
        hackerone_handle="nour-h1",
        program_headers={"X-Bug-Bounty": "Intigriti-nour"},
    )
    assert result["exit_code"] == 0, result["stderr"][:400]
    seen = _Recorder.seen[-1]
    assert seen.get("HackerOne") == "nour-h1"
    assert seen.get("X-Bug-Bounty") == "Intigriti-nour"


def test_the_bootstrap_carries_the_headers_and_nothing_secret(tmp_path, monkeypatch):
    monkeypatch.setenv("ARSENAL_API_KEY", "server-secret-value-0123456789")
    env = runner.prepare_header_bootstrap(
        str(tmp_path), None, program_headers={"X-Bug-Bounty": "Intigriti-nour"}
    )
    assert env[program_headers.HEADERS_ENV] == '{"X-Bug-Bounty": "Intigriti-nour"}'
    assert "PYTHONPATH" in env
    assert "ARSENAL_HACKERONE_HANDLE" not in env
    assert os.path.exists(os.path.join(str(tmp_path), "sitecustomize.py"))
    child = runner.build_env(str(tmp_path), env)
    assert "ARSENAL_API_KEY" not in child
    assert all("server-secret" not in value for value in child.values())


def test_install_is_idempotent():
    import http.client

    connection = http.client.HTTPConnection
    names = ("request", "putrequest", "putheader", "endheaders")
    originals = {name: getattr(connection, name) for name in names}
    try:
        assert program_headers.install({"X-Bug-Bounty": "Intigriti-nour"}) is True
        patched = connection.request
        assert program_headers.install({"X-Other": "yes"}) is True
        assert connection.request is patched
    finally:
        for name, original in originals.items():
            setattr(connection, name, original)
