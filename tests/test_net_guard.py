# -*- coding: utf-8 -*-
"""The scope guard: a request to a host the run was not given never leaves.

Every assertion here is on the receiving server, not on the client raising: a
client that raises after the bytes went out would pass a test written the other
way round, and that is the failure this guard exists to stop.
"""
from __future__ import annotations

import http.server
import json
import os
import threading

import pytest

from engine import net_guard, runner


class _Recorder(http.server.BaseHTTPRequestHandler):
    seen = []

    def do_GET(self):  # noqa: N802 - the base class spells it this way
        _Recorder.seen.append({
            "host": self.headers.get("Host"),
            "path": self.path,
            "x-bug-bounty": self.headers.get("X-Bug-Bounty"),
        })
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _serve():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "127.0.0.1:%d" % server.server_address[1]


def _write_tool(body, name="tool.py"):
    path = os.path.join(runner.work_dir(), name)
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(body)
    return path


def _script(address, extra_headers=None):
    host, _, port = address.partition(":")
    headers = (", headers=" + json.dumps(extra_headers)) if extra_headers else ""
    return (
        "import http.client\n"
        "connection = http.client.HTTPConnection(%r, %d, timeout=5)\n"
        "connection.request('GET', '/', body=None%s)\n"
        "connection.getresponse().read()\n" % (host, int(port), headers)
    )


def test_the_header_reaches_the_in_scope_host_and_the_other_host_is_never_reached():
    inside, inside_addr = _serve()
    outside, outside_addr = _serve()
    try:
        _Recorder.seen.clear()
        result = runner.run_tool(
            _write_tool(_script(inside_addr)),
            [],
            timeout=30,
            program_headers={"X-Bug-Bounty": "HackerOne-nour"},
            scope_hosts=[inside_addr],
        )
        assert result["exit_code"] == 0, result["stderr"][:400]
        arrived = [row for row in _Recorder.seen if row["host"] == inside_addr]
        assert arrived, "the in-scope request never arrived: %r" % (_Recorder.seen,)
        assert arrived[0]["x-bug-bounty"] == "HackerOne-nour"

        before = len(_Recorder.seen)
        result = runner.run_tool(
            _write_tool(_script(outside_addr), name="outside.py"),
            [],
            timeout=30,
            program_headers={"X-Bug-Bounty": "HackerOne-nour"},
            scope_hosts=[inside_addr],
        )
        assert result["exit_code"] != 0, "the out-of-scope request was allowed"
        assert len(_Recorder.seen) == before, (
            "a request reached the out-of-scope host: %r" % (_Recorder.seen[before:],))
    finally:
        for server in (inside, outside):
            server.shutdown()
            server.server_close()


def test_no_scope_list_refuses_every_connection():
    inside, inside_addr = _serve()
    try:
        _Recorder.seen.clear()
        result = runner.run_tool(
            _write_tool(_script(inside_addr)),
            [],
            timeout=30,
            scope_hosts=[],
        )
        assert result["exit_code"] != 0, "a run with no scope list was allowed to connect"
        assert _Recorder.seen == [], (
            "a request went out with no scope list: %r" % (_Recorder.seen,))
    finally:
        inside.shutdown()
        inside.server_close()


def test_a_request_that_claims_another_host_is_refused():
    inside, inside_addr = _serve()
    try:
        _Recorder.seen.clear()
        result = runner.run_tool(
            _write_tool(_script(inside_addr, {"Host": "evil.test"})),
            [],
            timeout=30,
            scope_hosts=[inside_addr],
        )
        assert result["exit_code"] != 0, "a request claiming another host was allowed"
        assert _Recorder.seen == [], (
            "the request arrived despite claiming another host: %r" % (_Recorder.seen,))
    finally:
        inside.shutdown()
        inside.server_close()


def test_the_allowlist_permits_a_source_service_and_nothing_under_a_bare_name():
    entries = ["in-scope.test"]
    allowlist = ["crt.sh", ".crt.sh"]
    assert net_guard.check("crt.sh", 443, entries, allowlist) is None
    assert net_guard.check("logs.crt.sh", 443, entries, allowlist) is None
    for host in ("notcrt.sh", "crt.sh.evil.test", "evil.test"):
        with pytest.raises(net_guard.OutOfScope):
            net_guard.check(host, 443, entries, allowlist)


def test_an_address_is_checked_as_an_address():
    with pytest.raises(net_guard.OutOfScope):
        net_guard.check("10.1.2.3", 80, ["in-scope.test"], [])
    assert net_guard.check("10.1.2.3", 80, ["10.1.0.0/16"], []) is None
    assert net_guard.check("127.0.0.1", 8080, ["127.0.0.1:8080"], []) is None
    with pytest.raises(net_guard.OutOfScope):
        net_guard.check("127.0.0.1", 8081, ["127.0.0.1:8080"], [])
