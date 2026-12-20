"""The counter-marker: a real tool, a real fixture, and a finding that survives the gate.

The four tools the adapter already reads are one family, so a wrapper tested only on
them could be fitted to that shape. This runs `idor_test` itself against a local
fixture that answers a genuine cross-account object, takes the tool's actual stdout,
and requires the marker to arrive as its own finding rather than as noise.
"""

import http.server
import json
import os
import subprocess
import sys
import threading

import pytest

from engine import container, findings as findings_model

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(REPO, "data", "scripts", "idor_test.py")


class _Fixture(http.server.BaseHTTPRequestHandler):
    """A genuine IDOR: TOKEN-A can read item 1 and item 2, and item 2 is B's."""

    def do_GET(self):  # noqa: N802 - the base class names it
        auth = self.headers.get("Authorization", "")
        if auth == "Bearer TOKEN-A" and self.path.startswith("/items/2"):
            self._answer(200, {"id": 2, "owner": "B", "email": "b@example.test"})
        elif auth == "Bearer TOKEN-A" and self.path.startswith("/items/1"):
            self._answer(200, {"id": 1, "owner": "A"})
        else:
            self._answer(404, {"error": "not found"})

    def _answer(self, status, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return


@pytest.fixture(scope="module")
def server():
    httpd = http.server.HTTPServer(("127.0.0.1", 0), _Fixture)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd.server_address[1]
    httpd.shutdown()


def _run_tool(port):
    completed = subprocess.run(
        [sys.executable, TOOL, "http://127.0.0.1:%d/" % port,
         "--resource", "items", "--auth-token", "TOKEN-A",
         "--brute-start", "1", "--brute-end", "3"],
        capture_output=True, text=True, timeout=60,
    )
    return completed, json.loads(completed.stdout)


def test_a_real_idor_marker_arrives_as_its_own_finding(server):
    completed, payload = _run_tool(server)
    assert completed.returncode == 0, completed.stderr
    assert payload["findings"], "the tool did not report the object it was allowed to see"

    found = findings_model.from_tool_output(
        {"id": "idor_test", "version": "1"}, "http://127.0.0.1:%d/" % server, payload)
    assert len(found) == 1, [item.get("title") for item in found]
    marker = found[0]
    # The adapter marks the container kind and keeps the class separately.
    assert marker["kind"] == "finding"
    assert marker["finding_kind"] == "brute_force_idor"
    assert marker["severity"] == "high"

    split = container.split(found)
    assert len(split["findings"]) == 1
    assert split["findings"][0]["finding_kind"] == "brute_force_idor"
    assert split["diagnostics"] == []


def test_the_tools_own_noise_does_not_become_a_finding(server):
    """The fixture answers 404 to everything but A's two objects: nothing else counts."""
    _completed, payload = _run_tool(server)
    titles = [row.get("title") for row in payload.get("findings") or []]
    assert len(titles) == 1
    assert "not found" not in json.dumps(payload.get("findings") or []).lower()
