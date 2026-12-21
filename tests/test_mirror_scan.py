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


class _Args:
    def __init__(self, family=None, only=None, limit=9):
        self.family, self.only, self.limit = family, only, limit


def test_a_family_that_is_not_in_the_list_probes_nothing():
    import mirror_scan as m

    urls = ["https://www.airbnb.com/", "https://one.hoteltonight.com/"]
    fams = m.families(urls)
    assert m.plan(fams, urls, _Args(family="airbnb.com")) == ["https://www.airbnb.com/"]
    assert m.plan(fams, urls, _Args(family="example.com")) == []
    assert m.plan(fams, urls, _Args(family="airbnb.com", only="next")) == []


def test_a_two_label_public_suffix_is_not_a_family():
    import mirror_scan as m

    assert m.registrable("foo.co.uk") == "foo.co.uk"
    assert m.registrable("bar.co.uk") == "bar.co.uk"
    assert m.registrable("www.airbnb.com") == "airbnb.com"


def test_main_groups_before_it_plans():
    """Pinning plan() alone leaves `fams = {}` passing every test."""
    source = open(os.path.join(ROOT, "scripts", "mirror_scan.py")).read()
    assert "fams = families(all_urls)" in source, (
        "main must build the families from the asset list; otherwise an empty dict passes")


def test_main_uses_plan_not_the_listing_order():
    source = open(os.path.join(ROOT, "scripts", "mirror_scan.py")).read()
    assert "picks = plan(fams, all_urls, args)" in source, (
        "main must call plan(); otherwise deleting the grouping leaves the tests green")


def test_a_shell_is_decided_per_response_not_per_host():
    """geofilters serves a real robots.txt and its shell at other paths; a host list cannot tell."""
    import mirror_scan as m

    rows = [
        {"url": "https://h.example/ctl", "status": 200, "bytes": 396716, "sha256": "shell",
         "content_type": "text/html", "control": True},
        {"url": "https://h.example/robots.txt", "status": 200, "bytes": 45,
         "sha256": "file", "content_type": "text/plain"},
        {"url": "https://h.example/login", "status": 200, "bytes": 396700,
         "sha256": "shell2", "content_type": "text/html"},
    ]
    shell = m.shell_rows(rows)
    assert "https://h.example/login" in shell
    assert "https://h.example/robots.txt" not in shell, "a real text file was called a shell"


def test_an_empty_404_is_not_a_shell():
    import mirror_scan as m

    rows = [
        {"url": "https://h.example/ctl", "status": 404, "bytes": 0, "sha256": "empty",
         "content_type": None, "control": True},
        {"url": "https://h.example/login", "status": 404, "bytes": 0, "sha256": "empty",
         "content_type": None},
    ]
    assert m.shell_rows(rows) == set()


def test_a_plain_http_row_does_not_break_the_summary():
    """A --http row carries no `server` key. The summary read it directly, so every --http run
    ended in KeyError after the case file had already been written - the run looked failed while
    the artefact was complete."""
    source = open(os.path.join(ROOT, "scripts", "mirror_scan.py")).read()
    assert 'r.get("server")' in source, "the summary reads r['server'] and crashes on an http row"
