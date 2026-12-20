# -*- coding: utf-8 -*-
"""A page that answers two identical requests differently cannot be judged on a difference."""
import http.server
import importlib.util
import os
import sys
import threading
import uuid

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SCRIPT = os.path.join(ROOT, "data", "scripts",
                      "csrf_tester_token_presence_token_validat.py")


def _load():
    spec = importlib.util.spec_from_file_location("csrf_tool", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _serve(dynamic):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _answer(self):
            nonce = str(uuid.uuid4()) if dynamic else "fixed"
            body = ("<html><body>%s</body></html>" % nonce).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            self._answer()

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            self._answer()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _validate(server):
    import requests
    module = _load()
    session = requests.Session()
    try:
        return module.validate_token(session, "http://127.0.0.1:%d/" % server.server_port)
    finally:
        server.shutdown()
        server.server_close()


def test_a_page_that_changes_on_every_request_is_not_judged():
    findings = _validate(_serve(dynamic=True))
    assert any("could not be evaluated" in f for f in findings), findings
    assert not any("possible CSRF protection missing" in f for f in findings), findings


def test_a_stable_page_with_no_difference_is_still_reported():
    findings = _validate(_serve(dynamic=False))
    assert any("possible CSRF protection missing" in f for f in findings), findings
