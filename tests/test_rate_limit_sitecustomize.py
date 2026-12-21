"""A published rate limit is enforced at the transport, in a real subprocess.

portswigger asks for one request per second; files for two. The tools burst their own
requests, so the pace has to live under them. `sitecustomize.py` patches `requests` when
`ARSENAL_MIN_REQUEST_INTERVAL` is set, and does nothing when it is not.
"""

import http.server
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def _server():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


SCRIPT = """
import time, requests, sys
url = sys.argv[1]
start = time.monotonic()
requests.get(url, timeout=5)
requests.get(url, timeout=5)
print("%.3f" % (time.monotonic() - start))
"""


def test_two_requests_are_spaced_by_the_interval():
    server = _server()
    try:
        url = "http://127.0.0.1:%d/" % server.server_address[1]
        env = dict(os.environ)
        env["ARSENAL_MIN_REQUEST_INTERVAL"] = "0.5"
        env["PYTHONPATH"] = str(ROOT)
        done = subprocess.run([sys.executable, "-c", SCRIPT, url], capture_output=True,
                              text=True, env=env, timeout=30)
        assert done.returncode == 0, done.stderr[-400:]
        elapsed = float(done.stdout.strip())
        assert elapsed >= 0.5, "two requests were sent %.3fs apart" % elapsed
    finally:
        server.shutdown()


def test_without_the_variable_nothing_is_patched():
    server = _server()
    try:
        url = "http://127.0.0.1:%d/" % server.server_address[1]
        env = dict(os.environ)
        env.pop("ARSENAL_MIN_REQUEST_INTERVAL", None)
        env["PYTHONPATH"] = str(ROOT)
        done = subprocess.run([sys.executable, "-c", SCRIPT, url], capture_output=True,
                              text=True, env=env, timeout=30)
        assert done.returncode == 0, done.stderr[-400:]
        elapsed = float(done.stdout.strip())
        assert elapsed < 0.5, "the throttle applied without being asked for: %.3fs" % elapsed
    finally:
        server.shutdown()
