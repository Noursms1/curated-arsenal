# -*- coding: utf-8 -*-
"""The fetch that brings a bundle in is auditable, or it does not happen.

The layer's tools read files; this is the step that makes a file out of a host,
and it is the only place in the layer that sends a request. So the controls are
about the record, not the parser: a run without the program's sentence and the
fact that it was read is refused, and a run that does happen writes every request
down with its time, host, status and hash, so the fetching can be accounted for
the way the inventory is.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(BASE_DIR, "scripts", "bundle_pull.py")


def run(*args, cwd=None):
    return subprocess.run([sys.executable, SCRIPT] + list(args), capture_output=True, text=True,
                          timeout=60, cwd=cwd or BASE_DIR)


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/":
            body = b'<html><script src="/app.js"></script><script src="https://example.com/away.js"></script></html>'
            self.send_response(200)
        elif self.path == "/app.js":
            body = b'fetch("https://api.example.test/v1/users");'
            self.send_response(200)
        else:
            body = b"no"
            self.send_response(404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def serve():
    server = HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def test_a_fetch_without_the_permission_record_is_refused_and_sends_nothing(tmp_path):
    result = run("--page", "https://example.com/", "--out", str(tmp_path / "out.json"))
    assert result.returncode == 2
    body = json.loads(result.stdout)
    assert body["refusal"]["class"] == "no_permission_record"
    assert not (tmp_path / "out.json").exists(), "a refused run must not leave a record of requests"


def test_a_fetch_with_the_record_writes_every_request_down(tmp_path):
    server = serve()
    try:
        port = server.server_address[1]
        out = tmp_path / "record.json"
        result = run("--page", "http://127.0.0.1:%d/" % port,
                     "--policy-sentence", "Automated testing of in-scope assets is permitted.",
                     "--policy-url", "https://example.com/policy",
                     "--policy-read-at", "2026-12-21T16:50:00+02:00",
                     "--automation-allowed", "--rate", "600", "--max-bundles", "1",
                     "--header", "X-Bug-Bounty: HackerOne-tester",
                     "--header", "X-Bug-Bounty: Timestamp-21-12-2026 16:50",
                     "--out", str(out))
        assert result.returncode == 0, result.stderr
        record = json.loads(out.read_text())
        assert record["host"] == "127.0.0.1"
        assert record["policy_sentence"].startswith("Automated testing")
        assert record["policy_url"] == "https://example.com/policy"
        assert record["headers_sent"] == ["X-Bug-Bounty", "X-Bug-Bounty"]
        # The page's own script is fetched; the one it loads from another host is
        # named as not fetched, because that host is not the program's.
        assert [item["url"] for item in record["requests"]] == [
            "http://127.0.0.1:%d/" % port, "http://127.0.0.1:%d/app.js" % port]
        assert record["third_party_scripts_not_fetched"] == [
            {"url": "https://example.com/away.js", "why": "a third-party host the scope does not name"}]
        for item in record["requests"]:
            assert item["fetched_at"] and item["status"] == 200 and item["sha256"]
        assert record["bundles"][0]["url"].endswith("/app.js")
        extraction = record["bundles"][0]["extraction"]
        assert extraction["status"] == "completed"
        assert [row["value"] for row in extraction["endpoints"]] == ["https://api.example.test/v1/users"]
        written = Path(record["bundles"][0]["path"]).read_bytes()
        assert written == b'fetch("https://api.example.test/v1/users");'
    finally:
        server.shutdown()


def test_a_page_that_is_not_a_url_is_refused():
    result = run("--page", "example.com", "--policy-sentence", "x", "--policy-url", "https://example.com/p",
                 "--policy-read-at", "2026-12-21T16:50:00+02:00", "--automation-allowed")
    assert result.returncode == 2
    assert json.loads(result.stdout)["refusal"]["class"] == "not_a_url"
