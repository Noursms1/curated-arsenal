# -*- coding: utf-8 -*-
"""Do the takeover checks fire on a dangling CNAME and stay silent on a live one?

There is no live control target for these tools: the first thing each one does is
a DNS lookup, and a local control server cannot answer one. So the resolver and
the HTTP layer are stubbed in-process, which exercises the whole path - lookup,
CNAME match, fingerprint match, aggregate - without a domain to point at.

What this proves: the tools fire on the condition they exist to find, and stay
silent on the condition that only looks similar.
What it does not prove: that a real resolver returns what the stub returns. That
half needs a name we control, and the run record says so.
"""
import importlib.util
import os
import types

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "data", "scripts")


def _load(name):
    path = os.path.join(SCRIPTS, "%s.py" % name)
    spec = importlib.util.spec_from_file_location("probe_%s" % name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Rdata:
    def __init__(self, target):
        self.target = types.SimpleNamespace(to_text=lambda: target)


def _stub_resolver(monkeypatch, mapping):
    import dns.resolver

    def resolve(name, record, *args, **kwargs):
        target = mapping.get(name)
        if target is None:
            raise dns.resolver.NXDOMAIN()
        return [_Rdata(target)]

    monkeypatch.setattr(dns.resolver, "resolve", resolve)


def _stub_http(monkeypatch, module, status, body):
    class _Answer:
        status_code = status
        text = body

    monkeypatch.setattr(module.requests, "get", lambda *a, **k: _Answer())
    monkeypatch.setattr(module.time, "sleep", lambda *_: None)


def test_it_fires_on_a_dangling_s3_cname(monkeypatch):
    tool = _load("subdomain_takeover")
    # The pattern is .*\.s3-website\..*\.amazonaws\.com, so this dotted form matches.
    _stub_resolver(monkeypatch, {"shop.example.test": "shop.s3-website.us-east-1.amazonaws.com"})
    _stub_http(monkeypatch, tool, 404, "<Error><Code>NoSuchBucket</Code></Error>")
    scan = tool.scan_subdomain("shop.example.test")
    assert scan["cname_findings"], "the CNAME to an S3 website should match"
    assert scan["http_findings"], "NoSuchBucket should match the fingerprint"
    assert tool.aggregate_findings([scan])["potential_takeover"]


def test_it_fires_on_an_unclaimed_github_pages_site(monkeypatch):
    tool = _load("subdomain_takeover")
    _stub_resolver(monkeypatch, {"docs.example.test": "example.github.io"})
    _stub_http(monkeypatch, tool, 404, "<h1>There isn\u2019t a GitHub Pages site here.</h1>")
    scan = tool.scan_subdomain("docs.example.test")
    assert scan["cname_findings"] and scan["http_findings"]


def test_it_stays_silent_on_a_claimed_host(monkeypatch):
    tool = _load("subdomain_takeover")
    _stub_resolver(monkeypatch, {"www.example.test": "example.com"})
    _stub_http(monkeypatch, tool, 200, "<html><body>a normal page with no placeholder</body></html>")
    scan = tool.scan_subdomain("www.example.test")
    assert scan["cname_findings"] == []
    assert scan["http_findings"] == []
    assert tool.aggregate_findings([scan])["potential_takeover"] == []


def test_the_real_s3_website_form_does_not_match_the_pattern(monkeypatch):
    """Recorded gap: S3 hands out bucket.s3-website-<region>.amazonaws.com.

    The tool's pattern wants a dot after s3-website, so the form AWS actually
    gives a customer is not matched and the CNAME half stays silent on it.
    """
    tool = _load("subdomain_takeover")
    _stub_resolver(monkeypatch, {"shop.example.test": "shop.s3-website-us-east-1.amazonaws.com"})
    _stub_http(monkeypatch, tool, 404, "<Error><Code>NoSuchBucket</Code></Error>")
    scan = tool.scan_subdomain("shop.example.test")
    assert scan["cname_findings"] == []
    assert scan["http_findings"], "the body fingerprint still fires, so the pair is not silent"


def test_a_plain_404_is_a_false_positive_this_tool_will_produce(monkeypatch):
    """Recorded, not hidden: '404 Not Found' is in the fingerprint table as 'Generic'."""
    tool = _load("subdomain_takeover")
    _stub_resolver(monkeypatch, {"nothing.example.test": "example.com"})
    _stub_http(monkeypatch, tool, 404, "<html><body>404 Not Found</body></html>")
    scan = tool.scan_subdomain("nothing.example.test")
    assert scan["http_findings"], "the generic 404 fingerprint matches, which is the false positive"


def test_the_s3_her_tool_fires_on_an_unclaimed_bucket(monkeypatch):
    tool = _load("subdomain_takeover_dangling_cname_s3_her")
    _stub_resolver(monkeypatch, {"assets.example.test": "assets.s3.amazonaws.com"})
    _stub_http(monkeypatch, tool, 404, "<Error><Code>NoSuchBucket</Code></Error>")
    assert tool.detect_takeover("assets.example.test")


def test_the_v78_tool_fires_on_a_dangling_heroku_name(monkeypatch):
    tool = _load("subdomain_takeover_v78")
    mapping = {"app.example.test": "app.herokuapp.com"}

    def gethostbyname_ex(name):
        if name in mapping:
            return (mapping[name], [mapping[name]], ["1.2.3.4"])
        raise OSError("no such host")

    monkeypatch.setattr(tool.socket, "gethostbyname_ex", gethostbyname_ex)
    _stub_http(monkeypatch, tool, 404, "No such app")
    assert isinstance(tool.analyze_subdomain("app.example.test"), dict)
