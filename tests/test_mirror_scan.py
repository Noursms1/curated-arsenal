"""A refused request is an answer, not a failure.

`probe()` used to let urllib raise on a 403, so the caller filed a refused surface as an error row.
The reviewer's point: nothing tested it, so the fix could be reverted without a failure. This does.
"""

import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import mirror_scan  # noqa: E402


class _Refuser(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        self.send_response(403)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"go away")

    def log_message(self, *a):  # silence the test output
        pass


def _serve():
    srv = HTTPServer(("127.0.0.1", 0), _Refuser)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def test_a_403_is_a_status_row_not_an_error_row():
    srv = _serve()
    try:
        row = mirror_scan.probe("http://127.0.0.1:%d" % srv.server_address[1])
    finally:
        srv.shutdown()
    assert "error" not in row, "a refused surface was filed as a failure: %r" % row
    assert row["status"] == 403
    assert row["bytes"] == len(b"go away")
    assert set(row["headers"]) >= {"strict-transport-security", "content-security-policy"}


def test_families_groups_by_registrable_domain():
    urls = ["https://www.airbnb.com/", "https://next.airbnb.com/", "https://api.airbnb.com/",
            "https://one.hoteltonight.com/"]
    fams = mirror_scan.families(urls)
    assert len(fams["airbnb.com"]) == 3
    assert len(fams["hoteltonight.com"]) == 1
