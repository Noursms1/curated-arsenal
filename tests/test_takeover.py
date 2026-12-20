"""The takeover check, proven against answers we control.

Every lookup here is a stub: the resolver returns the CNAME we chose and says
whether the target exists, the page read returns the text we chose. A check that
only ever sees the real internet cannot be shown to fire, so this is the proof
the live run depends on.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from engine import takeover


class _Name:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


class _Rdata:
    """Shaped like dnspython's: the record has a `.target` that renders itself."""

    def __init__(self, target):
        self.target = _Name(target)

    def to_text(self):
        return self.target.to_text()


class _Answer(list):
    pass


class StubResolver:
    """Answers chosen by the test, keyed by (name, type)."""

    def __init__(self, answers=None, missing=None):
        self.answers = answers or {}
        self.missing = set(missing or [])

    def resolve(self, name, rtype):
        key = (name.lower(), rtype.upper())
        if key in self.missing or key not in self.answers:
            raise _NoAnswer("nothing for %s %s" % (name, rtype))
        return _Answer([_Rdata(value) for value in self.answers[key]])


class _NoAnswer(Exception):
    pass


class StubResponse:
    def __init__(self, status, text=""):
        self.status_code = status
        self.text = text


class StubGet:
    def __init__(self, pages=None):
        self.pages = pages or {}
        self.calls = []

    def __call__(self, url, **kwargs):
        self.calls.append((url, kwargs.get("headers") or {}))
        page = self.pages.get(url)
        if page is None:
            raise _NoAnswer("no page stubbed for %s" % url)
        return StubResponse(*page)


def test_a_dangling_cname_to_a_claimable_service_is_reported_as_a_candidate():
    resolver = StubResolver(
        answers={("dev.example.com", "CNAME"): ["old-bucket.s3.amazonaws.com."]},
        missing=[("old-bucket.s3.amazonaws.com", "A")],
    )
    get = StubGet({"https://dev.example.com": (404, "NoSuchBucket")})
    record = takeover.check_host("dev.example.com", resolver=resolver, get=get)
    assert record["verdict"] == "candidate"
    assert record["cnames"] == ["old-bucket.s3.amazonaws.com"]
    assert record["service"] == "AWS S3 bucket"
    assert record["target_resolves"] is False
    assert record["claim"] == "observed"
    assert "claim" in record["not_claimed"]


def test_a_name_that_still_points_at_a_live_target_is_clean():
    resolver = StubResolver(
        answers={
            ("shop.example.com", "CNAME"): ["live.netlify.app."],
            ("live.netlify.app", "A"): ["1.2.3.4"],
        },
    )
    get = StubGet({"https://shop.example.com": (200, "welcome to the shop")})
    record = takeover.check_host("shop.example.com", resolver=resolver, get=get)
    assert record["verdict"] == "clean"
    assert record["service"] == "Netlify"
    assert record["target_resolves"] is True


def test_a_provider_missing_site_page_behind_a_cname_is_a_candidate_even_if_the_target_answers():
    resolver = StubResolver(
        answers={
            ("docs.example.com", "CNAME"): ["legacy.github.io."],
            ("legacy.github.io", "A"): ["185.199.108.153"],
        },
    )
    get = StubGet({"https://docs.example.com": (404, "There isn't a GitHub Pages site here")})
    record = takeover.check_host("docs.example.com", resolver=resolver, get=get)
    assert record["verdict"] == "candidate"
    assert record["fingerprint"] == "GitHub Pages"


def test_a_host_with_no_cname_is_not_a_pass_and_says_why():
    resolver = StubResolver(missing=[("www.example.com", "CNAME")])
    record = takeover.check_host("www.example.com", resolver=resolver, get=StubGet())
    assert record["verdict"] == "no_cname"
    assert record["claim"] == "observed"
    assert "resolver said" in record["note"]


def test_a_cname_to_a_service_we_do_not_know_is_unproven_not_clean():
    resolver = StubResolver(answers={("x.example.com", "CNAME"): ["thing.unknown-vendor.example."]})
    record = takeover.check_host("x.example.com", resolver=resolver, get=StubGet())
    assert record["verdict"] == "unproven"
    assert record["claim"] == "unproven"


def test_the_run_caps_itself_and_counts_what_it_saw():
    resolver = StubResolver(missing=[("a.example.com", "CNAME"), ("b.example.com", "CNAME")])
    report = takeover.check_hosts(["a.example.com", "b.example.com", "c.example.com"],
                                  resolver=resolver, get=StubGet(), limit=2)
    assert report["checked"] == 2
    assert report["counts"] == {"no_cname": 2}
    assert report["candidates"] == []


def test_the_check_sends_the_program_header_when_it_reads_a_page():
    resolver = StubResolver(
        answers={("dev.example.com", "CNAME"): ["old.s3.amazonaws.com."]},
        missing=[("old.s3.amazonaws.com", "A")],
    )
    get = StubGet({"https://dev.example.com": (404, "")})
    takeover.check_host("dev.example.com", resolver=resolver, get=get,
                        headers={"X-HackerOne-Research": "nsmso"})
    assert get.calls[0][1] == {"X-HackerOne-Research": "nsmso"}


def test_nothing_in_the_module_can_register_or_claim_a_name():
    source = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                               "engine", "takeover.py")).read()
    for forbidden in ("requests.post", "requests.put", "requests.delete", "boto3", "create_"):
        assert forbidden not in source


def test_a_cname_into_a_cdn_is_clean_with_its_reason_not_unproven():
    resolver = StubResolver(answers={("www.shop.com", "CNAME"): ["www.shop.com.cdn.cloudflare.net."]})
    record = takeover.check_host("www.shop.com", resolver=resolver, get=StubGet())
    assert record["verdict"] == "clean"
    assert "Cloudflare" in record["note"]
    assert record["claim"] == "observed"


def test_an_akamai_edge_target_is_recognised_by_suffix():
    resolver = StubResolver(answers={("a.example.com", "CNAME"): ["example.com.edgekey.net."]})
    record = takeover.check_host("a.example.com", resolver=resolver, get=StubGet())
    assert record["verdict"] == "clean"
    assert "Akamai" in record["note"]


def test_a_cname_back_into_the_hosts_own_domain_is_clean():
    resolver = StubResolver(answers={("www.bumble.com", "CNAME"): ["bumble.com."]})
    record = takeover.check_host("www.bumble.com", resolver=resolver, get=StubGet())
    assert record["verdict"] == "clean"
    assert "own domain" in record["note"]


def test_a_claimable_suffix_wins_over_the_infrastructure_map():
    resolver = StubResolver(
        answers={("dev.example.com", "CNAME"): ["gone.s3.amazonaws.com."]},
        missing=[("gone.s3.amazonaws.com", "A")],
    )
    get = StubGet({"https://dev.example.com": (404, "NoSuchBucket")})
    record = takeover.check_host("dev.example.com", resolver=resolver, get=get)
    assert record["verdict"] == "candidate"
    assert record["service"] == "AWS S3 bucket"


def test_a_google_sites_cname_that_dangles_is_a_candidate_and_still_not_claimed():
    resolver = StubResolver(
        answers={("old.example.com", "CNAME"): ["ghs.googlehosted.com."]},
        missing=[("ghs.googlehosted.com", "A")],
    )
    get = StubGet({"https://old.example.com": (404, "not found")})
    record = takeover.check_host("old.example.com", resolver=resolver, get=get)
    assert record["verdict"] == "candidate"
    assert record["service"] == "Google Sites (ghs)"
    assert record["not_claimed"]


def test_azure_front_door_and_gitlab_pages_are_classified_not_guessed():
    assert takeover.infrastructure_for("x.azurefd.net") == "Azure Front Door"
    assert takeover.infrastructure_for("team.gitlab.io").startswith("GitLab Pages")
    # Webflow is an edge case in the public reference and its fingerprint is too
    # generic to be a signal, so it stays unknown on purpose.
    assert takeover.infrastructure_for("x.webflow.com") is None
    assert takeover.service_for("x.webflow.com") is None
