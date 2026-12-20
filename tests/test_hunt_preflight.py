# -*- coding: utf-8 -*-
"""A 404 is not a clean target.

The loop's first real run recorded a clean verdict on `gateway.superhuman.com`, whose
every path answers 404. Nothing was reflected because nothing was there, and the
silence was written down as if the application had been tested - the exact defect the
project exists to prevent, this time in the hunt instrument itself. The preflight
asks the target once before any payload and refuses the question when it does not
answer.
"""
import http.server
import os
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

from investigate import _preflight  # noqa: E402


def _serve(status):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b"<html><body>answer</body></html>"
            self.send_response(status)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def test_a_404_target_is_refused_before_any_payload():
    server = _serve(404)
    try:
        reason = _preflight("http://127.0.0.1:%d/" % server.server_port)
    finally:
        server.shutdown()
        server.server_close()
    assert reason and "404" in reason, reason
    assert "proves nothing" in reason


def test_a_target_that_answers_is_not_refused():
    server = _serve(200)
    try:
        assert _preflight("http://127.0.0.1:%d/" % server.server_port) is None
    finally:
        server.shutdown()
        server.server_close()


def test_an_unreachable_target_is_refused_with_the_error():
    reason = _preflight("http://127.0.0.1:1/", timeout=3)
    assert reason and ("Connection" in reason or "Error" in reason), reason
