# -*- coding: utf-8 -*-
"""Which exchange a finding's pair is built from."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import container  # noqa: E402

REQ = lambda path: {"kind": "request", "excerpt": "GET %s HTTP/1.1\nHost: example.test\n\n" % path}
RES = lambda code: {"kind": "response", "excerpt": "HTTP/1.1 %s\n\nbody" % code}


def test_the_last_complete_exchange_wins():
    evidence = [REQ("/a"), RES(200), REQ("/b"), RES(500)]
    request, response = container.exchange_from_evidence(evidence)
    assert "GET /b " in request["excerpt"]
    assert "HTTP/1.1 500" in response["excerpt"]


def test_a_trailing_request_without_an_answer_does_not_destroy_the_pair():
    """The SQLi tool lists its time-based probes after the answer that matters."""
    evidence = [REQ("/sqli?q=1%27"), RES(200), REQ("/sqli?q=1%27%27"), REQ("/sqli?q=x")]
    request, response = container.exchange_from_evidence(evidence)
    assert "GET /sqli?q=1%27 " in request["excerpt"]
    assert response is not None and "HTTP/1.1 200" in response["excerpt"]


def test_a_request_alone_is_still_only_a_request():
    request, response = container.exchange_from_evidence([REQ("/a")])
    assert request is not None and response is None


def test_prose_is_never_an_exchange():
    evidence = [{"kind": "request", "excerpt": "parameter q = <script>"},
                {"kind": "response", "excerpt": "payload present in the body"}]
    request, response = container.exchange_from_evidence(evidence)
    assert request is None and response is None
