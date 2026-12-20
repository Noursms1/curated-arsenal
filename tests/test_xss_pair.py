# -*- coding: utf-8 -*-
"""The reflected-XSS finding must carry the exchange that proves it."""
import base64
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app as A  # noqa: E402
from engine import controls  # noqa: E402

TOOL = "xss_reflected"


def test_the_reflection_finding_carries_a_request_line_and_a_status_line():
    url = controls.url_for(TOOL)
    assert url, "the reflection control did not start"
    with A.app.app_context():
        tool = {t.get("id"): t for t in A.registry().public_tools()}[TOOL]
        done = subprocess.run([sys.executable, tool["file_path"], url],
                              capture_output=True, text=True, timeout=90)
        payload = A._tool_payload(tool, {
            "status": "ok", "stdout": done.stdout, "stderr": done.stderr,
            "exit_code": done.returncode, "timed_out": False}, target=url, scan_id="s")
    findings = payload.get("findings") or []
    assert findings, "the control should make the scanner raise a finding"
    pair = findings[0].get("pair") or {}
    assert pair, "the finding must carry a pair"
    request = base64.b64decode((pair.get("request") or {}).get("raw") or "").decode("utf-8", "replace")
    response = base64.b64decode((pair.get("response") or {}).get("raw") or "").decode("utf-8", "replace")
    assert request.splitlines()[0].startswith("GET /")
    assert response.splitlines()[0].startswith("HTTP/1.1 2")
    assert "<script>" in response or "%3Cscript%3E" in response


def test_the_stored_finding_carries_the_re_read_and_the_bytes_that_carried_the_marker():
    """Stored XSS used to report True/False and throw the answer away.

    The proof is the re-read that brought the payload back: the request line, then
    the status line and the bytes that decided it.
    """
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        stored = {"value": ""}

        def _send(self, extra=""):
            body = ('<html><body>%s<form action="/echo" method="post">'
                    '<input name="q"></form></body></html>' % extra).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._send(self.stored["value"])

        def do_POST(self):
            from urllib.parse import parse_qs
            length = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(length).decode("utf-8", "replace")
            values = parse_qs(raw)
            self.stored["value"] = " ".join(v for vs in values.values() for v in vs)
            self._send(self.stored["value"])

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        with A.app.app_context():
            tool = {t.get("id"): t for t in A.registry().public_tools()}["xss_stored"]
        import importlib.util
        spec = importlib.util.spec_from_file_location("xss_stored", tool["file_path"])
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        report = module.run_scan("http://127.0.0.1:%d/" % server.server_port)
    finally:
        server.shutdown()
        server.server_close()

    findings = report.get("findings") or []
    assert findings, "the echoing page should make the scanner raise a finding"
    evidence = findings[0].get("evidence") or []
    kinds = [e.get("kind") for e in evidence]
    assert "request" in kinds and "response" in kinds, kinds
    request = next(e for e in evidence if e.get("kind") == "request")["excerpt"]
    response = next(e for e in evidence if e.get("kind") == "response")["excerpt"]
    assert request.startswith("GET /") and "Host: 127.0.0.1:" in request, request
    assert response.startswith("HTTP/1.1 200"), response
    assert "<script>" in response, response


def test_a_bare_host_is_probed_rather_than_refused():
    """A host with no query string used to close the question as cannot-determine.

    The parameter was never the target's to supply - it is ours to pick, and the
    names it picks are named in the diagnostics so a reader knows what was guessed.
    """
    import json
    import subprocess

    from engine import controls

    url = controls.url_for("xss_reflected")
    bare = url.split("/reflect")[0] + "/"
    tool = None
    with A.app.app_context():
        tool = {t.get("id"): t for t in A.registry().public_tools()}["xss_reflected"]
    done = subprocess.run([sys.executable, tool["file_path"], bare],
                          capture_output=True, text=True, timeout=90)
    body = json.loads(done.stdout)
    assert body["status"] == "completed", body.get("summary")
    assert body["requests_sent"] > 0, body.get("requests_sent")
    assumed = (body.get("results") or {}).get("assumed_parameters") or []
    assert "q" in assumed, assumed
    assert any("assumed names" in d.get("message", "") for d in body.get("diagnostics") or [])
