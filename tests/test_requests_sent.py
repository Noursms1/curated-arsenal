# -*- coding: utf-8 -*-
"""requests_sent: the count the scan pipeline needs to cap traffic, not processes.

The counter sits on the class that puts a request on the wire, so it counts what
the tool actually sent: every redirect hop, every retry, and a request that was
issued before the tool died.
"""
from __future__ import annotations

import http.server
import importlib.util
import json
import os
import socket
import threading

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MODULE_PATH = os.path.join(BASE_DIR, "data", "scripts", "_contract.py")


def _load():
    spec = importlib.util.spec_from_file_location("_contract_requests", MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):                                   # noqa: N802 - http.server API
        if self.path.startswith("/redirect"):
            self.send_response(302)
            self.send_header("Location", "/landed")
            self.end_headers()
            return
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):                       # keep the test output quiet
        pass


@pytest.fixture()
def server():
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:%d" % httpd.server_address[1]
    finally:
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)


@pytest.fixture()
def contract():
    """A fresh module per test: the counter is process-wide state."""
    module = _load()
    module.count_requests()
    return module


def test_one_request_is_one(contract, server):
    import requests

    requests.get(server + "/", timeout=5)
    assert contract.requests_sent() == 1


def test_a_redirect_hop_is_counted(contract, server):
    import requests

    response = requests.get(server + "/redirect", timeout=5)
    assert response.status_code == 200
    assert contract.requests_sent() == 2


def test_a_request_that_never_connected_still_counts(contract):
    import requests

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        closed = probe.getsockname()[1]
    with pytest.raises(requests.RequestException):
        requests.get("http://127.0.0.1:%d/" % closed, timeout=2)
    assert contract.requests_sent() == 1


def test_the_envelope_carries_the_count(contract, server):
    import requests

    requests.get(server + "/", timeout=5)
    payload = contract.report(tool="fixture", target=server)
    assert payload["requests_sent"] == 1


def test_a_tool_that_builds_its_own_payload_can_add_it(contract, server):
    import requests

    requests.get(server + "/", timeout=5)
    payload = contract.add_requests_sent({"tool": "fixture", "status": "completed"})
    assert payload["requests_sent"] == 1


def test_a_tool_that_never_counted_has_no_field():
    """No number is better than a number nobody measured."""
    module = _load()
    payload = module.report(tool="fixture", target="t")
    assert "requests_sent" not in payload
    assert "requests_sent" not in module.add_requests_sent({"tool": "fixture"})
