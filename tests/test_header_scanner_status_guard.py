# -*- coding: utf-8 -*-
"""A page that refused to load is not a page with missing headers."""
import http.server
import json
import os
import subprocess
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

SCRIPT = os.path.join(ROOT, "data", "scripts", "http_security_header_scanner.py")


def _serve(status):
    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            body = b"<html><body>answer</body></html>"
            self.send_response(status)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def _run(server):
    try:
        done = subprocess.run([sys.executable, SCRIPT, "http://127.0.0.1:%d/" % server.server_port],
                              capture_output=True, text=True, timeout=60)
    finally:
        server.shutdown()
        server.server_close()
    return done


def test_a_403_is_not_checked_rather_than_seven_missing_headers():
    done = _run(_serve(403))
    body = json.loads(done.stdout)
    assert body["status"] == "not_checked", body["status"]
    assert body["findings"] == [], body["findings"]
    assert body["status_code"] == 403


def test_a_302_is_not_checked_rather_than_seven_missing_headers():
    done = _run(_serve(302))
    body = json.loads(done.stdout)
    assert body["status"] == "not_checked", body["status"]
    assert body["findings"] == []


def test_a_200_with_no_headers_still_reports_them():
    """The guard must not silence the case the tool exists for."""
    done = _run(_serve(200))
    body = json.loads(done.stdout)
    assert body["status"] == "completed", body["status"]
    assert len(body["findings"]) == 7, len(body["findings"])
