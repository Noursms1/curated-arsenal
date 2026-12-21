# -*- coding: utf-8 -*-
"""A tool that examined three URLs, counted them, and found nothing.

The count is the contract's own counter, not a number this file typed: three
requests go to a server this file starts, and `requests_sent` is what
_contract counted. This is the case a verdict layer must call clean and
billable.
"""
import json
import os
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                       "..", "..", "..", "data", "scripts")
sys.path.insert(0, os.path.abspath(SCRIPTS))
import _contract  # noqa: E402

_contract.count_requests()


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - the base class names it
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"nothing wrong here")

    def log_message(self, *args):
        pass


server = HTTPServer(("127.0.0.1", 0), _Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d/" % server.server_address[1]
for _ in range(3):
    urllib.request.urlopen(base, timeout=5).read()
server.shutdown()

print(json.dumps({
    "tool": "counts_real",
    "status": "completed",
    "findings": [],
    "diagnostics": [],
    "requests_sent": _contract.requests_sent(),
}))
