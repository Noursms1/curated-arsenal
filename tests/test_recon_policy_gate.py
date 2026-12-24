# -*- coding: utf-8 -*-
"""The chain's own fetch obeys the program's rule, from inside the process.

The route above authorises the scope; the fetch is made by this process, where no route
sees it. That is the seventh door, and the one that looked shut: a program that forbids
automated testing still received the chain's page fetch because the only gate on the path
was the route's. This is the control for that.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import recon


def policy_of(handle):
    with open(os.path.join(ROOT, "data", "policies", "%s.md" % handle), encoding="utf-8") as fh:
        return fh.read()


def test_a_forbidden_program_gets_no_page_and_no_route_check(monkeypatch):
    asked = []

    def counting_fetch(url, **kwargs):
        # Only the program's own hosts are the question: the chain also asks
        # certificate transparency and ASN services, which are not the program.
        if "vimeo.com" in url:
            asked.append(url)
            raise AssertionError("no request to the program's host may go out: %s" % url)
        raise AssertionError("third-party source asked: %s" % url)

    # The chain's other sources are stubbed out, so the only thing that could reach
    # the program's host is the page fetch this test is about.
    monkeypatch.setattr(recon.http, "fetch", counting_fetch)
    monkeypatch.setattr(recon.ct, "discover", lambda *a, **k: {"hosts": [], "count": 0})
    monkeypatch.setattr(recon.dns_intel, "resolve", lambda *a, **k: {"hosts": [], "count": 0})
    monkeypatch.setattr(recon.asn_source, "lookup", lambda *a, **k: {"records": []})
    report = recon.run("vimeo.com", program="vimeo", policy=policy_of("vimeo"),
                       tools=(), max_hosts=1, include_endpoints=True)
    assert asked == []
    assert report["policy_gate"]["verdict"] == "forbidden"
    assert "DO NOT use automated tools or scanners" in (report["policy_gate"]["sentence"] or "")
    assert report["steps"]["subdomains"] is not None


def test_an_unread_policy_refuses_the_page_fetch_too(monkeypatch):
    """Silence is not permission, and neither is a policy nobody read.

    The route checks have always refused an unread posture; the page fetch did not, so
    the same run refused twenty paths and then asked for the page. The two now agree.
    """
    asked = []

    def counting_fetch(url, **kwargs):
        if "example-unread.test" in url:
            asked.append(url)
            raise AssertionError("no page fetch may go out: %s" % url)
        raise AssertionError("third-party source asked: %s" % url)

    monkeypatch.setattr(recon.http, "fetch", counting_fetch)
    monkeypatch.setattr(recon.ct, "discover", lambda *a, **k: {"hosts": [], "count": 0})
    monkeypatch.setattr(recon.dns_intel, "resolve", lambda *a, **k: {"hosts": [], "count": 0})
    monkeypatch.setattr(recon.asn_source, "lookup", lambda *a, **k: {"records": []})
    report = recon.run("example-unread.test", program="no-such-program", policy=None,
                       tools=(), max_hosts=1, include_endpoints=True)
    assert asked == []
    assert report["policy_gate"]["verdict"] == "not_stated"
    assert "no policy this run could read" in report["policy_gate"]["reason"]
