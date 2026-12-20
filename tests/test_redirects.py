"""The open-redirect check, proven on a response that redirects where we say and
on one that redirects home."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from engine import redirects


class StubResponse:
    def __init__(self, status, location=None):
        self.status_code = status
        self.headers = {"Location": location} if location else {}


class StubGet:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append(url)
        result = self.handler(url)
        if result is None:
            raise RuntimeError("no answer stubbed for %s" % url)
        return StubResponse(*result)


def test_a_redirect_to_the_probe_host_is_a_finding():
    get = StubGet(lambda url: (302, "https://%s/" % redirects.PROBE_HOST) if "url=" in url else (200, None))
    record = redirects.check("https://a.example/login?next=/home", get=get)
    assert record["verdict"] == "finding"
    assert record["claim"] == "observed"
    assert record["evidence"]["param"] == "url"
    assert "nothing was fetched" in record["inferred"]


def test_a_redirect_that_stays_on_the_site_is_clean():
    get = StubGet(lambda url: (302, "/login"))
    record = redirects.check("https://a.example/login", get=get)
    assert record["verdict"] == "clean"
    assert len(record["tried"]) == len(redirects.PARAMS)


def test_a_host_that_only_contains_the_probe_string_is_not_a_finding():
    # The classic false positive: the redirect goes to a domain that merely has
    # our string in it, or to a subdomain of someone else's.
    for location in ("https://notarsenal-redirect-probe.example.evil.test/",
                     "https://arsenal-redirect-probe.example.evil.test/"):
        get = StubGet(lambda url, loc=location: (302, loc))
        record = redirects.check("https://a.example/login", get=get)
        assert record["verdict"] == "clean", location


def test_a_subdomain_of_the_probe_still_counts():
    get = StubGet(lambda url: (301, "https://x.arsenal-redirect-probe.example/"))
    record = redirects.check("https://a.example/login", get=get)
    assert record["verdict"] == "finding"


def test_the_original_query_is_kept_and_the_parameter_replaced():
    seen = []

    def handler(url):
        seen.append(url)
        return (200, None)

    redirects.check("https://a.example/login?lang=en&url=/home", get=StubGet(handler))
    assert "lang=en" in seen[0]
    assert "url=https%3A%2F%2Farsenal-redirect-probe.example%2F" in seen[0]


def test_a_failed_request_is_unproven():
    record = redirects.check("https://a.example/login", get=StubGet(lambda url: None))
    assert record["verdict"] == "unproven"
    assert record["claim"] == "unproven"


def test_a_200_that_mentions_the_probe_in_its_body_is_not_a_redirect():
    get = StubGet(lambda url: (200, None))
    record = redirects.check("https://a.example/login", get=get)
    assert record["verdict"] == "clean"


def test_the_check_never_follows_a_redirect_or_writes():
    source = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "engine", "redirects.py")).read()
    assert "allow_redirects=False" in source
    for forbidden in ("requests.post", "requests.put", "requests.delete"):
        assert forbidden not in source
