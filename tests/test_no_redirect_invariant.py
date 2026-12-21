# -*- coding: utf-8 -*-
"""The no-redirect invariant: a 3xx is an observation, and the destination is never contacted.

The owner's order: the withdrawn defect becomes an invariant, not a deletion. A local
server answers 302 pointing at a second local server; the second server must receive
zero requests, and the row must record the destination. This test has to keep passing
after the guard lands - if the guard rebuilds the request path and loses this
behaviour, three things would be fixed and one that worked would be broken.
"""

import http.server
import os
import sys
import threading

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "data", "scripts"))

import passive_enum  # noqa: E402


class _Recorder(http.server.BaseHTTPRequestHandler):
    """A local server that answers once with a 302 and counts every request it sees."""

    hits = []
    location = None
    status = 302

    def do_GET(self):  # noqa: N802 - the base class names it
        type(self).hits.append(self.path)
        self.send_response(type(self).status)
        self.send_header("Location", type(self).location)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


def _serve(location=None, status=302):
    handler = type("H", (_Recorder,), {"hits": [], "location": location, "status": status})
    server = http.server.HTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, handler


def test_a_302_is_recorded_and_the_destination_is_never_contacted():
    destination, destination_handler = _serve()
    destination_url = "http://127.0.0.1:%d/should-never-be-reached" % destination.server_address[1]
    source, source_handler = _serve(location=destination_url)

    try:
        result = passive_enum.root_request("http://127.0.0.1:%d/" % source.server_address[1], timeout=5)
    finally:
        source.shutdown()
        destination.shutdown()

    assert result["status"] == 302, "the 3xx must be recorded as the status, not followed"
    assert source_handler.hits == ["/"], "the source was asked once"
    assert destination_handler.hits == [], (
        "the redirect destination was contacted: %r - a 3xx is an observation, not a hop" % destination_handler.hits)
    headers = {k.lower(): v for k, v in result["headers"].items()}
    assert headers.get("location") == destination_url, "the row must record where the redirect pointed"


def test_the_row_carries_the_destination_as_data():
    destination, _ = _serve()
    destination_url = "http://127.0.0.1:%d/elsewhere" % destination.server_address[1]
    source, _ = _serve(location=destination_url)
    try:
        result = passive_enum.root_request("http://127.0.0.1:%d/" % source.server_address[1], timeout=5)
        label, why, title, location = passive_enum.classify("127.0.0.1", result)
    finally:
        source.shutdown()
        destination.shutdown()

    assert label == "redirect"
    assert location == destination_url
    assert destination_url in why


def test_a_following_opener_does_reach_the_second_server():
    """The breaking control: the measurement is real.

    Without this, "the destination received zero requests" could mean a server that does
    not record rather than a hop that did not happen. The same two servers, opened with
    urllib's default opener, must produce a request on the second one.
    """
    import urllib.request

    destination, destination_handler = _serve(status=200)
    destination_url = "http://127.0.0.1:%d/reached" % destination.server_address[1]
    source, _ = _serve(location=destination_url)
    try:
        with urllib.request.urlopen("http://127.0.0.1:%d/" % source.server_address[1], timeout=5) as response:
            response.read()
    finally:
        source.shutdown()
        destination.shutdown()

    assert destination_handler.hits == ["/reached"], (
        "a following opener did not reach the destination, so the no-redirect test proves nothing: %r"
        % destination_handler.hits)
