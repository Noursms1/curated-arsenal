"""The takeover check's resolver path, proven against answers we control.

Subdomain takeover is the one class where a finding is a live liability: a
dangling CNAME pointing at a claimable service means someone can claim it. So the
check is only allowed near a live host after its DNS lookup has been proven
against names whose answers we control - here, by replacing the resolver the
tool actually calls (`dns.resolver.resolve`) and the HTTP fetch it uses
(`requests.get`) with stubs. Nothing in this file touches the network.
"""

import importlib.util
import os

import dns.resolver
import pytest

SCRIPT = os.path.join("data", "scripts", "subdomain_takeover.py")


def _load():
    spec = importlib.util.spec_from_file_location("subdomain_takeover_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class _Answer:
    def __init__(self, target):
        self.target = type("Target", (), {"to_text": lambda self, t=target: t})()


def _stub_resolver(monkeypatch, module, target):
    def resolve(name, record, *args, **kwargs):
        assert record == "CNAME"
        return [_Answer(target)]

    monkeypatch.setattr(module.dns.resolver, "resolve", resolve)


def _stub_http(monkeypatch, module, status, body):
    def get(url, timeout=None):
        return type("Response", (), {"status_code": status, "text": body})()

    monkeypatch.setattr(module.requests, "get", get)


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    module = _load()
    monkeypatch.setattr(module.time, "sleep", lambda seconds: None)


def test_a_dangling_cname_to_a_claimable_service_is_reported(monkeypatch):
    module = _load()
    _stub_resolver(monkeypatch, module, "d111111abcdef8.cloudfront.net.")
    _stub_http(monkeypatch, module, 404, "Not Found")
    scan = module.scan_subdomain("shop.example.com")
    assert scan["cname_findings"], "a CNAME into CloudFront must match the service pattern"
    assert scan["cname_findings"][0]["service"] == "AWS CloudFront"
    aggregated = module.aggregate_findings([scan])
    assert aggregated["potential_takeover"]


def test_a_control_name_that_is_not_a_claimable_service_is_silent(monkeypatch):
    module = _load()
    _stub_resolver(monkeypatch, module, "www.example.net.")
    _stub_http(monkeypatch, module, 200, "<html>a real page with real content</html>")
    scan = module.scan_subdomain("shop.example.com")
    assert scan["cname_findings"] == []
    assert scan["http_findings"] == []
    assert module.aggregate_findings([scan])["potential_takeover"] == []


def test_a_service_placeholder_page_is_reported_even_without_a_cname(monkeypatch):
    module = _load()
    _stub_resolver(monkeypatch, module, "somewhere.example.")
    _stub_http(monkeypatch, module, 404, "<html><Code>NoSuchBucket</Code></html>")
    scan = module.scan_subdomain("assets.example.com")
    assert scan["http_findings"], "NoSuchBucket is a placeholder a takeover would sit on"


def test_an_nxdomain_answer_is_silence_and_not_a_crash(monkeypatch):
    module = _load()

    def resolve(name, record, *args, **kwargs):
        raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(module.dns.resolver, "resolve", resolve)
    _stub_http(monkeypatch, module, 404, "")
    scan = module.scan_subdomain("gone.example.com")
    assert scan["cname_findings"] == []
    assert module.aggregate_findings([scan])["potential_takeover"] == []


def test_the_tool_resolves_through_the_module_a_test_can_replace():
    """The proof rests on this: the lookup goes through dns.resolver.resolve."""
    module = _load()
    assert module.dns.resolver is dns.resolver
    source = open(SCRIPT, encoding="utf-8").read()
    assert "dns.resolver.resolve(" in source


def test_the_control_record_names_the_resolver_test_and_the_function_it_swaps():
    from engine import controls

    entry = controls.resolver_control("subdomain_takeover")
    assert entry is not None
    assert entry["resolves_through"] == "dns.resolver.resolve"
    assert os.path.exists(entry["test"])
    assert controls.resolver_control("xss_reflected") is None
