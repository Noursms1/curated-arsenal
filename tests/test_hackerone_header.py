# -*- coding: utf-8 -*-
"""The HackerOne header: optional, validated, and actually on the wire."""
from __future__ import annotations

import http.server
import os
import threading

import pytest

from engine import hackerone_header, runner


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


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("nour", "nour"),
        ("@nour", "nour"),
        ("  nour-omar_1.2  ", "nour-omar_1.2"),
        ("", None),
        (None, None),
    ],
)
def test_handle_normalisation(raw, expected):
    assert hackerone_header.normalize_handle(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["nour omar", "nour\nX-Evil: 1", "a" * 65, "-nour", "nour;rm", "nöur"],
)
def test_bad_handles_are_refused(raw):
    with pytest.raises(ValueError):
        hackerone_header.normalize_handle(raw)


def test_header_reaches_the_wire_through_urllib(tmp_path, local_server):
    script = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    result = runner.run_tool(script, [], timeout=30, hackerone_handle="nour")
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert _Recorder.seen
    assert _Recorder.seen[-1].get("HackerOne") == "nour"


def test_header_reaches_the_wire_through_requests(tmp_path, local_server):
    script = _write_tool(
        tmp_path,
        "import requests\n"
        "requests.get(%r, timeout=5)\n" % local_server,
    )
    result = runner.run_tool(script, [], timeout=30, hackerone_handle="nour")
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert _Recorder.seen[-1].get("HackerOne") == "nour"


def test_no_header_without_a_handle(tmp_path, local_server):
    script = _write_tool(
        tmp_path,
        "import urllib.request\n"
        "urllib.request.urlopen(%r, timeout=5).read()\n" % local_server,
    )
    result = runner.run_tool(script, [], timeout=30)
    assert result["exit_code"] == 0, result["stderr"][:400]
    assert _Recorder.seen
    assert "HackerOne" not in _Recorder.seen[-1]


def test_install_is_idempotent():
    import http.client

    # Every hook install() touches is restored, not only request(). Leaving
    # putrequest/putheader/endheaders patched (and the flag on endheaders) made
    # this test decide what the wire tests below could observe.
    connection = http.client.HTTPConnection
    names = ("request", "putrequest", "putheader", "endheaders")
    originals = {name: getattr(connection, name) for name in names}
    try:
        assert hackerone_header.install("nour") is True
        patched = connection.request
        assert hackerone_header.install("someone-else") is True
        assert connection.request is patched
    finally:
        for name, original in originals.items():
            setattr(connection, name, original)


def test_bootstrap_is_written_only_when_a_handle_is_set(tmp_path):
    assert runner.prepare_header_bootstrap(str(tmp_path), None) == {}
    assert not os.path.exists(os.path.join(str(tmp_path), "sitecustomize.py"))
    env = runner.prepare_header_bootstrap(str(tmp_path), "nour")
    assert env[hackerone_header.HANDLE_ENV] == "nour"
    assert "PYTHONPATH" in env
    assert os.path.exists(os.path.join(str(tmp_path), "sitecustomize.py"))


def test_child_environment_still_has_no_server_secrets(tmp_path, monkeypatch):
    monkeypatch.setenv("ARSENAL_API_KEY", "server-secret-value-0123456789")
    env = runner.build_env(str(tmp_path), runner.prepare_header_bootstrap(str(tmp_path), "nour"))
    assert "ARSENAL_API_KEY" not in env
    assert all("server-secret" not in value for value in env.values())
