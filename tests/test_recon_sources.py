# -*- coding: utf-8 -*-
"""The recon chain: four states per source, and no step that reports a clean
zero for a question no provider answered.

Every test here is hermetic. The one place that would reach the network is
monkeypatched, so the suite never scans anything.
"""
from __future__ import annotations

import pytest

from engine import recon
from engine.sources import asn as asn_source
from engine.sources import cdn, ct, dns_intel, endpoints, fingerprint, http, states, whattotest
from engine.sources.states import SourceOutcome


# ---------------------------------------------------------------- the states
def test_the_four_states_are_closed():
    assert states.STATES == ("answered", "empty", "blocked", "could_not_ask")


def test_an_answered_source_with_nothing_in_it_is_empty():
    outcome = SourceOutcome(id="x", label="X", step="s", state=states.ANSWERED, count=0)
    assert outcome.state == states.EMPTY


def test_an_unknown_state_is_refused():
    with pytest.raises(ValueError):
        SourceOutcome(id="x", label="X", step="s", state="maybe")


def _outcome(state, name="src", count=0):
    return SourceOutcome(id=name, label=name, step="s", state=state, count=count)


def test_one_refusal_does_not_make_a_step_empty():
    outcomes = [_outcome(states.BLOCKED, "crt"), _outcome(states.ANSWERED, "certspotter", 3)]
    assert states.rollup(outcomes) == states.ANSWERED
    assert states.is_partial(outcomes) is True


def test_every_source_refused_is_blocked_not_empty():
    outcomes = [_outcome(states.BLOCKED, "crt"), _outcome(states.BLOCKED, "certspotter")]
    assert states.rollup(outcomes) == states.BLOCKED
    sentence = states.sentence("subdomains", outcomes, "hosts")
    assert "refused to answer" in sentence
    assert "not the same as nothing being there" in sentence


def test_no_source_reached_is_could_not_ask():
    outcomes = [_outcome(states.COULD_NOT_ASK, "crt")]
    assert states.rollup(outcomes) == states.COULD_NOT_ASK
    assert "could not be reached" in states.sentence("subdomains", outcomes)


def test_an_answered_empty_source_is_the_only_clean_zero():
    outcomes = [_outcome(states.EMPTY, "certspotter")]
    assert states.rollup(outcomes) == states.EMPTY
    assert "had nothing for this target" in states.sentence("subdomains", outcomes)


def test_a_partial_answer_says_it_is_incomplete():
    outcomes = [_outcome(states.ANSWERED, "certspotter", 2), _outcome(states.COULD_NOT_ASK, "crt")]
    sentence = states.sentence("subdomains", outcomes, "hosts")
    assert "incomplete" in sentence


# ------------------------------------------------------- what a refusal looks like
@pytest.mark.parametrize(
    "status,body,content_type,expect_state",
    [
        (403, '{"detail":"no"}', "application/json", states.BLOCKED),
        (429, "slow down", "text/plain", states.BLOCKED),
        (502, "<html>bad gateway</html>", "text/html", states.COULD_NOT_ASK),
        (200, "<!DOCTYPE html><html>nope</html>", "text/html", states.BLOCKED),
        (200, "[BEGIN_HEADERS] <BR><BR>Unsupported use of the service", "text/html", states.BLOCKED),
        (200, "[]", "application/json", states.ANSWERED),
        (200, "", "application/json", states.ANSWERED),
        (200, "a,b,c", "text/csv", states.BLOCKED),
        (200, "Access denied for this request", "text/plain", states.BLOCKED),
    ],
)
def test_a_response_is_classified_the_same_way_for_every_source(status, body, content_type, expect_state):
    state, detail = http.classify(status, {"content-type": content_type}, body, "json")
    assert state == expect_state, detail


def test_a_server_error_is_not_a_refusal():
    state, detail = http.classify(503, {}, "", "json")
    assert state == states.COULD_NOT_ASK
    assert "failed, it did not answer" in detail


# ------------------------------------------- certificate transparency
def test_the_apex_is_what_certificates_are_issued_under():
    assert ct.apex_of("api.slack.com") == "slack.com"
    assert ct.apex_of("x.ai") == "x.ai"
    assert ct.apex_of("https://a.b.example.co.uk/path") == "example.co.uk"


def test_only_hosts_under_the_apex_survive():
    kept = ct.clean_hosts(
        ["*.api.slack.com", "API.Slack.com", "evil.example", "slack.com", "a.b.slack.com"],
        "slack.com",
    )
    assert kept == {"api.slack.com", "a.b.slack.com"}


def _patch_ct(monkeypatch, behaviour):
    """Replace every subdomain source with a fixed behaviour."""

    def make(name):
        def source(apex, timeout):
            outcome = behaviour(name)
            if isinstance(outcome, Exception):
                raise outcome
            hosts, ips, note = outcome
            return hosts, ips, note

        return source

    for name in ct.DEFAULT_SOURCES:
        monkeypatch.setitem(ct.SOURCES, name, make(name))


def test_a_blocked_source_is_reported_and_the_step_still_answers(monkeypatch):
    def behaviour(name):
        if name == "crt":
            return ct._Unavailable(states.COULD_NOT_ASK, "HTTP 502: the provider failed", "https://crt.sh/")
        if name == "certspotter":
            return ({"api.slack.com", "www.slack.com"}, {}, "2 issuances")
        return (set(), {}, "nothing")

    _patch_ct(monkeypatch, behaviour)
    result = ct.discover("api.slack.com")
    assert result["state"] == states.ANSWERED
    assert result["count"] == 2
    assert result["partial"] is True
    by_id = {item.id: item for item in result["outcomes"]}
    assert by_id["crt"].state == states.COULD_NOT_ASK
    assert "502" in by_id["crt"].detail
    assert by_id["certspotter"].state == states.ANSWERED
    assert "incomplete" in result["sentence"]


def test_every_source_refused_never_reads_as_an_empty_domain(monkeypatch):
    def behaviour(name):
        return ct._Unavailable(states.BLOCKED, "HTTP 403 from the provider", "https://x/")

    _patch_ct(monkeypatch, behaviour)
    result = ct.discover("api.slack.com")
    assert result["count"] == 0
    assert result["state"] == states.BLOCKED
    assert "not the same as nothing being there" in result["sentence"]


def test_the_hackertarget_csv_gives_hosts_and_addresses(monkeypatch):
    class Answer:
        ok = True
        state = states.ANSWERED
        detail = ""
        url = "https://api.hackertarget.com/hostsearch/?q=slack.com"
        body = "api.slack.com,104.18.18.80\nwww.slack.com,104.18.18.81\nnot-slack.example,1.2.3.4\n"

    monkeypatch.setattr(ct.http, "fetch", lambda *a, **k: Answer())
    hosts, ips, note = ct._hackertarget("slack.com", 5)
    assert hosts == {"api.slack.com", "www.slack.com"}
    assert ips["api.slack.com"] == {"104.18.18.80"}
    assert "3 host,ip rows" in note


# ------------------------------------------------------------------------- DNS
def test_dns_states_follow_the_resolver():
    pytest.importorskip("dns.resolver")
    import dns.exception
    import dns.resolver

    class FakeAnswer:
        def __init__(self, values):
            self._values = values
            self.rrset = True

        def __iter__(self):
            return iter(self._values)

    class FakeRdata:
        def __init__(self, text):
            self._text = text

        def to_text(self):
            return self._text

    class Resolver:
        def __init__(self, behaviour):
            self.behaviour = behaviour

        def resolve(self, host, record_type, raise_on_no_answer=False):
            return self.behaviour(host, record_type)

    def answered(host, record_type):
        return FakeAnswer([FakeRdata("104.18.18.80")])

    record = dns_intel.query("x.ai", "A", resolver=Resolver(answered))
    assert record["state"] == states.ANSWERED
    assert record["values"] == ["104.18.18.80"]

    def missing(host, record_type):
        raise dns.resolver.NXDOMAIN()

    assert dns_intel.query("nope.x.ai", "A", resolver=Resolver(missing))["state"] == states.EMPTY

    def slow(host, record_type):
        raise dns.exception.Timeout()

    slow_record = dns_intel.query("x.ai", "A", resolver=Resolver(slow))
    assert slow_record["state"] == states.COULD_NOT_ASK
    assert "Timeout" in slow_record["detail"]


needs_dnspython = pytest.mark.skipif(
    not dns_intel.DNS_AVAILABLE,
    reason="dnspython is in requirements.txt, so the deployment has it; this sandbox may not",
)


@needs_dnspython
def test_dns_step_never_reports_answered_when_every_host_failed(monkeypatch):
    monkeypatch.setattr(
        dns_intel,
        "resolve_host",
        lambda host, **kwargs: {
            "host": host,
            "state": states.COULD_NOT_ASK,
            "records": {},
            "addresses": [],
            "cnames": [],
            "nameservers": [],
            "edge": [],
            "detail": "Timeout",
            "duration_ms": 0,
        },
    )
    monkeypatch.setattr(dns_intel, "_fallback_resolver", lambda: None)
    result = dns_intel.resolve(["x.ai"])
    assert result["state"] == states.COULD_NOT_ASK
    assert "Nothing about the zone was checked" in result["sentence"]


def test_a_missing_dnspython_is_reported_and_not_mistaken_for_no_records(monkeypatch):
    """The other branch of the same rule: without dnspython nothing was asked,
    so the step says that instead of showing every host as having no record.

    This runs wherever the suite runs, because it forces the missing dependency
    rather than depending on whether this sandbox happens to have it.
    """
    monkeypatch.setattr(dns_intel, "DNS_AVAILABLE", False)
    monkeypatch.setattr(dns_intel, "DNS_IMPORT_ERROR", "ModuleNotFoundError: No module named 'dns'")
    result = dns_intel.resolve(["x.ai"])
    assert result["state"] == states.COULD_NOT_ASK
    assert result["hosts"] == []
    assert "dnspython is not installed" in result["sentence"]
    assert "not a host with no records" in result["sentence"]

    # The per-query path agrees: could_not_ask, never empty.
    record = dns_intel.query("x.ai", "A")
    assert record["state"] == states.COULD_NOT_ASK
    assert "dnspython" in record["detail"]


# ------------------------------------------------------------------- the edge
def test_a_cname_header_or_pure_edge_network_names_the_edge():
    assert cdn.from_cname(["d123.cloudfront.net"])[0]["name"] == "Amazon CloudFront"
    assert cdn.from_headers({"cf-ray": "abc"})[0]["name"] == "Cloudflare"
    assert cdn.from_asn(13335)["name"] == "Cloudflare"
    assert cdn.from_asn(16509)["name"] == "Amazon AWS"
    merged = cdn.merge(cdn.from_cname(["x.cloudflare.net"]), cdn.from_headers({"cf-ray": "abc"}))
    assert merged[0]["kinds"] == ["cname", "header"]


def test_an_address_in_amazons_network_is_not_claimed_as_an_edge():
    dns_hosts = [
        {
            "host": "api.slack.com",
            "state": states.ANSWERED,
            "addresses": ["3.163.24.49"],
            "edge": [],
        }
    ]
    records = {"3.163.24.49": {"ip": "3.163.24.49", "asn": 16509, "prefix": "3.163.24.0/22"}}
    edge = recon._edge_for(dns_hosts, records, None, "api.slack.com")
    assert edge["edge_only"] is False
    assert "does not claim one" in edge["note"]


def test_an_address_in_amazons_network_is_an_edge_when_the_header_says_cloudfront():
    dns_hosts = [
        {"host": "api.slack.com", "state": states.ANSWERED, "addresses": ["3.163.24.49"], "edge": []}
    ]
    records = {"3.163.24.49": {"ip": "3.163.24.49", "asn": 16509}}
    page = http.Answer(url="https://api.slack.com/", state=states.ANSWERED, headers={"x-amz-cf-id": "abc"})
    edge = recon._edge_for(dns_hosts, records, page, "api.slack.com")
    assert edge["edge_only"] is True
    assert "Amazon CloudFront" in edge["cdns"]


# --------------------------------------------------------------- endpoints
def test_endpoints_come_from_the_file_that_named_them():
    html = '<script src="/static/app.js"></script><a href="/api/v2/users">u</a><link href="/a.css">'
    found = endpoints.from_html(html, "https://h.example/")
    values = {item["value"]: item for item in found}
    assert values["/api/v2/users"]["kind"] == "api_endpoint"
    assert values["/api/v2/users"]["source_url"] == "https://h.example/"
    assert "/a.css" not in values  # a stylesheet is not an endpoint

    assert endpoints.script_urls(html, "https://h.example/") == ["https://h.example/static/app.js"]

    bundle = endpoints.from_bundle('fetch("/api/internal/tokens")', "https://h.example/app.js", "h.example")
    assert bundle[0]["value"] == "/api/internal/tokens"
    assert bundle[0]["source_url"] == "https://h.example/app.js"


def test_a_site_that_refuses_the_page_says_blocked_not_empty(monkeypatch):
    blocked = http.Answer(
        url="https://x.example/",
        state=states.BLOCKED,
        detail="HTTP 403 from the provider",
        status=403,
    )
    monkeypatch.setattr(endpoints.http, "fetch", lambda *a, **k: blocked)
    result = endpoints.extract("x.example")
    assert result["state"] == states.BLOCKED
    assert result["count"] == 0
    assert "nothing was served" in result["sentence"].lower()


# -------------------------------------------------------------- fingerprint
def test_a_version_is_reported_only_when_the_site_states_it():
    merged = fingerprint.merge(
        fingerprint.from_headers({"server": "nginx/1.24.0", "x-powered-by": "PHP/8.1.2"}),
        fingerprint.from_cookies(["JSESSIONID=abc"]),
        fingerprint.from_html('<meta name="generator" content="WordPress 6.4.2">'),
    )
    by_name = {item["name"]: item for item in merged}
    assert by_name["nginx"]["version"] == "1.24.0"
    assert by_name["PHP"]["version"] == "8.1.2"
    assert by_name["WordPress"]["version"] == "6.4.2"
    assert by_name["Java"]["version"] is None
    for item in merged:
        assert item["evidence"], "every entry carries the string it was read from"


# --------------------------------------------------------------- what to test
def _registry_tools():
    return [
        {"id": "subenum1", "name": "SubEnum", "category": "Recon"},
        {"id": "dns_records", "name": "DNS Records", "category": "Recon"},
        {"id": "certificate_transparency", "name": "CT", "category": "Recon"},
        {"id": "http_security_header_scanner", "name": "Headers", "category": "Web"},
        {"id": "port_scanner_v41_final", "name": "Port Scanner", "category": "Network"},
        {"id": "tcp_connect_scanner", "name": "TCP", "category": "Network"},
        {"id": "snmp_community_tester", "name": "SNMP", "category": "Network"},
        {"id": "pe_analysis", "name": "PE", "category": "Malware"},
        {"id": "reentrancy", "name": "Reentrancy", "category": "Blockchain"},
    ]


def test_an_edge_only_target_names_the_tools_that_cannot_speak_to_it():
    report = {
        "edge": {"edge_only": True, "cdns": ["Cloudflare"], "waf": ["Cloudflare"]},
        "steps": {"subdomains": {"state": "answered", "sentence": ""}, "endpoints": {"endpoints": []}},
    }
    plan = whattotest.plan(report, _registry_tools())
    run_ids = {item["tool_id"] for item in plan["run"]}
    skip_ids = {item["tool_id"] for item in plan["skip"]}
    assert "dns_records" in run_ids and "subenum1" in run_ids
    assert "port_scanner_v41_final" in skip_ids
    assert "tcp_connect_scanner" in skip_ids
    assert "snmp_community_tester" in skip_ids
    assert "pe_analysis" in skip_ids
    assert any("edge-only" in note for note in plan["notes"])
    assert any("WAF" in note for note in plan["notes"])


def test_a_target_that_is_not_edge_only_does_not_dismiss_the_port_scanner():
    report = {"edge": {"edge_only": False, "cdns": [], "waf": []}, "steps": {}}
    plan = whattotest.plan(report, _registry_tools())
    assert "port_scanner_v41_final" not in {item["tool_id"] for item in plan["skip"]}


# ---------------------------------------------------------- the whole chain
def _stub_chain(monkeypatch, *, page_state=states.ANSWERED, sub_state=states.ANSWERED):
    def fake_discover(target, **kwargs):
        outcomes = [
            SourceOutcome(id="crt", label="crt.sh", step="subdomains", state=states.BLOCKED, detail="HTTP 502"),
            SourceOutcome(
                id="certspotter",
                label="Cert Spotter",
                step="subdomains",
                state=sub_state,
                count=2 if sub_state == states.ANSWERED else 0,
                detail="2 issuances",
            ),
        ]
        hosts = (
            [
                {"host": "api.slack.com", "sources": ["certspotter"], "ips": []},
                {"host": "dev.slack.com", "sources": ["certspotter"], "ips": []},
            ]
            if sub_state == states.ANSWERED
            else []
        )
        return {
            "apex": "slack.com",
            "hosts": hosts,
            "count": len(hosts),
            "outcomes": outcomes,
            "state": states.rollup(outcomes),
            "partial": True,
            "sentence": "Cert Spotter answered; crt.sh could not be reached.",
            "duration_ms": 10,
        }

    def fake_dns(hosts, **kwargs):
        records = [
            {
                "host": host,
                "state": states.ANSWERED,
                "records": {"A": {"state": states.ANSWERED, "values": ["104.18.18.80"], "detail": "1"}},
                "addresses": ["104.18.18.80"],
                "cnames": [],
                "nameservers": ["chelsea.ns.cloudflare.com."],
                "edge": cdn.merge(cdn.from_nameservers(["chelsea.ns.cloudflare.com."])),
                "duration_ms": 1,
            }
            for host in hosts
        ]
        return {
            "hosts": records,
            "count": len(records),
            "outcomes": [],
            "state": states.ANSWERED if records else states.COULD_NOT_ASK,
            "partial": False,
            "sentence": "%d hosts resolved" % len(records),
            "duration_ms": 5,
        }

    def fake_asn(addresses, **kwargs):
        outcomes = [
            SourceOutcome(
                id="hackertarget",
                label="HackerTarget AS lookup",
                step="asn",
                state=states.ANSWERED,
                count=1,
                detail="1 of 1 addresses",
            )
        ]
        return {
            "addresses": list(addresses),
            "records": [
                {
                    "ip": "104.18.18.80",
                    "asn": 13335,
                    "prefix": "104.18.16.0/20",
                    "holder": "CLOUDFLARENET",
                    "source": "api.hackertarget.com",
                }
            ],
            "outcomes": outcomes,
            "state": states.ANSWERED,
            "partial": False,
            "sentence": "HackerTarget AS lookup answered",
            "duration_ms": 3,
            "skipped_addresses": [],
        }

    page = http.Answer(
        url="https://api.slack.com/",
        state=page_state,
        detail="HTTP 403 from the provider" if page_state == states.BLOCKED else "",
        status=403 if page_state == states.BLOCKED else 200,
        body='<html><script src="/static/app.js"></script><a href="/api/v1/team">t</a></html>'
        if page_state == states.ANSWERED
        else "",
        headers={"cf-ray": "abc", "server": "nginx/1.24.0"} if page_state == states.ANSWERED else {},
        cookies=["JSESSIONID=x"] if page_state == states.ANSWERED else [],
        final_url="https://api.slack.com/",
    )

    monkeypatch.setattr(ct, "discover", fake_discover)
    monkeypatch.setattr(dns_intel, "resolve", fake_dns)
    monkeypatch.setattr(asn_source, "lookup", fake_asn)
    monkeypatch.setattr(http, "fetch", lambda *a, **k: page)
    monkeypatch.setattr(
        endpoints,
        "extract",
        lambda host, **kwargs: {
            "endpoints": [
                {
                    "value": "/api/v1/team",
                    "kind": "api_endpoint",
                    "source_url": "https://api.slack.com/",
                    "host": "api.slack.com",
                }
            ],
            "count": 1,
            "outcomes": [
                SourceOutcome(
                    id="page",
                    label="the site's HTML",
                    step="endpoints",
                    state=states.ANSWERED,
                    count=1,
                    detail="120 bytes",
                )
            ],
            "state": states.ANSWERED,
            "partial": False,
            "sentence": "1 candidate endpoint(s)",
            "page_url": "https://api.slack.com/",
            "duration_ms": 2,
        },
    )


def test_the_report_keeps_a_blocked_source_in_the_ledger(monkeypatch):
    _stub_chain(monkeypatch)
    report = recon.run("api.slack.com", program="slack", tools=_registry_tools())
    ledger = {item["id"]: item for item in report["sources"]}
    assert ledger["crt"]["state"] == states.BLOCKED
    assert "502" in ledger["crt"]["detail"]
    assert report["summary"]["sources_blocked"] == ["crt.sh"]
    assert report["steps"]["subdomains"]["state"] == states.ANSWERED
    assert report["steps"]["subdomains"]["partial"] is True


def test_every_step_carries_a_sentence(monkeypatch):
    _stub_chain(monkeypatch)
    report = recon.run("api.slack.com", program="slack", tools=_registry_tools())
    for name, step in report["steps"].items():
        assert step["sentence"].strip(), "step %s has no sentence" % name


def test_a_blocked_page_is_reported_as_blocked_in_both_steps(monkeypatch):
    _stub_chain(monkeypatch, page_state=states.BLOCKED)
    report = recon.run("api.slack.com", program="slack", tools=_registry_tools())
    assert report["steps"]["fingerprint"]["state"] == states.BLOCKED
    assert (
        "nothing was identified because nothing was served"
        in report["steps"]["fingerprint"]["sentence"].lower()
    )
    assert report["steps"]["fingerprint"]["technologies"] == []


def test_findings_match_the_shared_shape(monkeypatch):
    _stub_chain(monkeypatch)
    report = recon.run("api.slack.com", program="slack", tools=_registry_tools())
    assert report["findings"], "the chain found something and said nothing"
    required = {
        "id",
        "fingerprint",
        "title",
        "severity",
        "confidence",
        "target",
        "asset",
        "tool",
        "sources",
        "checked",
        "why_it_matters",
        "remediation",
        "evidence",
        "report",
        "first_seen",
        "last_seen",
    }
    for finding in report["findings"]:
        assert required <= set(finding), set(required) - set(finding)
        assert finding["id"].startswith("f_") and len(finding["id"]) == 14
        assert finding["severity"] in ("critical", "high", "medium", "low", "info")
        assert finding["confidence"] in ("certain", "firm", "tentative")
        assert finding["target"] in finding["fingerprint"], "the host is part of the fingerprint"
        assert set(finding["report"]) == {
            "title",
            "summary",
            "steps_to_reproduce",
            "impact",
            "remediation",
        }
        assert len(finding["evidence"]) <= 5
        for item in finding["evidence"]:
            assert len(item["excerpt"]) <= 1500
            assert set(item) == {"kind", "label", "excerpt"}


def test_finding_ids_are_stable_across_runs(monkeypatch):
    _stub_chain(monkeypatch)
    first = recon.run("api.slack.com", program="slack", tools=_registry_tools())
    second = recon.run("api.slack.com", program="slack", tools=_registry_tools())
    assert [f["id"] for f in first["findings"]] == [f["id"] for f in second["findings"]]


def test_the_report_names_the_edge_it_saw(monkeypatch):
    _stub_chain(monkeypatch)
    report = recon.run("api.slack.com", program="slack", tools=_registry_tools())
    assert report["edge"]["edge_only"] is True
    assert "Cloudflare" in report["edge"]["cdns"]


def test_hosts_are_ranked_so_the_target_comes_first():
    hosts = [
        {"host": "0.slack.com", "sources": ["a", "b"]},
        {"host": "dev.slack.com", "sources": ["a"]},
        {"host": "api.slack.com", "sources": ["a"]},
    ]
    chosen = recon.select_hosts(hosts, "slack.com", "api.slack.com", limit=3)
    assert chosen[0] == "api.slack.com"
    assert chosen.index("dev.slack.com") < chosen.index("0.slack.com")


# ------------------------------------------------------------------ the route
def test_the_route_answers_with_the_report(client, auth, monkeypatch):
    from engine import recon as recon_module

    called = {}

    def fake_run(target, **kwargs):
        called["target"] = target
        called["program"] = kwargs.get("program")
        return {
            "recon_version": "1",
            "target": target,
            "steps": {},
            "sources": [],
            "summary": {},
            "findings": [],
        }

    monkeypatch.setattr(recon_module, "run", fake_run)
    response = client.post(
        "/api/recon",
        json={"target": "in-scope.test", "program": "test-program"},
        headers=auth,
    )
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "ok"
    assert body["result"]["recon_version"] == "1"
    assert called == {"target": "in-scope.test", "program": "test-program"}


def test_the_route_needs_a_target(client, auth):
    response = client.post("/api/recon", json={"program": "test-program"}, headers=auth)
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"


def test_the_route_keeps_the_scope_gate(client, auth, monkeypatch):
    from engine import recon as recon_module

    def never(*args, **kwargs):  # pragma: no cover - the gate must stop the run
        raise AssertionError("the recon ran for an out-of-scope target")

    monkeypatch.setattr(recon_module, "run", never)
    response = client.post(
        "/api/recon",
        json={"target": "out-of-scope.test", "program": "test-program"},
        headers=auth,
    )
    assert response.status_code in (403, 400)
    assert response.get_json()["status"] in ("denied", "error")


def test_every_capability_resolves_against_the_real_catalogue(registry):
    """The catalogue is being consolidated. A capability whose ids all vanish
    must fail here rather than quietly disappear from the map."""
    by_id = {tool["id"]: tool for tool in registry.public_tools()}
    missing = [
        name
        for name, spec in whattotest.CAPABILITIES.items()
        if whattotest._pick(by_id, spec["ids"]) is None
    ]
    assert missing == [], "no live tool for: %s" % ", ".join(missing)


def test_every_tool_named_by_the_map_is_a_real_tool(registry):
    by_id = {tool["id"]: tool for tool in registry.public_tools()}
    report = {"edge": {"edge_only": True, "cdns": ["Cloudflare"], "waf": []}, "steps": {}}
    plan = whattotest.plan(report, list(by_id.values()))
    for item in plan["run"] + plan["skip"]:
        assert item["tool_id"] in by_id
        assert not by_id[item["tool_id"]].get("deprecated")


def test_nameservers_alone_do_not_make_a_cdn_claim():
    """A zone served by Cloudflare's or Amazon's nameservers says who runs the
    DNS. Naming that as the CDN in front of the host would be the claim this
    report refuses to make without a header, a CNAME or a pure-edge network."""
    dns_hosts = [
        {
            "host": "a.example",
            "state": states.ANSWERED,
            "addresses": ["192.0.2.5"],
            "edge": cdn.merge(cdn.from_nameservers(["ns1.awsdns-01.com"])),
        }
    ]
    records = {"192.0.2.5": {"ip": "192.0.2.5", "asn": 64500}}
    edge = recon._edge_for(dns_hosts, records, None, "a.example")
    assert edge["edge_only"] is False
    assert edge["cdns"] == []
    assert edge["dns_provider"] == ["Amazon Route 53"]


# ------------------------------------- every tool is named, in one bucket or the other
def _plans(registry):
    tools = registry.public_tools()
    by_id = {tool["id"]: tool for tool in tools}
    edge = whattotest.plan(
        {"edge": {"edge_only": True, "cdns": ["Cloudflare"], "waf": []}, "steps": {}}, tools
    )
    plain = whattotest.plan(
        {"edge": {"edge_only": False, "cdns": [], "waf": []}, "steps": {}}, tools
    )
    return by_id, edge, plain


def test_no_canonical_tool_is_left_in_neither_bucket(registry):
    """A map that names 18 of 73 tools and skips 24 silently drops 31. Every
    canonical tool is offered with a reason or refused with one."""
    by_id, edge, plain = _plans(registry)
    for label, plan in (("edge-only", edge), ("not edge-only", plain)):
        named = [item["tool_id"] for item in plan["run"] + plan["skip"]]
        assert sorted(named) == sorted(by_id), "%s left out: %s" % (
            label,
            sorted(set(by_id) - set(named)),
        )
        assert len(named) == len(set(named)), "%s names a tool twice" % label


def test_the_unmapped_reason_is_never_needed(registry):
    """The fallback exists so a new tool is not dropped. A test that needs it
    means the map has a gap, which is a decision to make, not a default."""
    _, edge, plain = _plans(registry)
    for plan in (edge, plain):
        assert [
            item["tool_id"]
            for item in plan["skip"]
            if item["why_not"] == whattotest.UNMAPPED_REASON
        ] == []


def test_every_entry_carries_a_reason_a_person_can_read(registry):
    _, edge, plain = _plans(registry)
    for plan in (edge, plain):
        for item in plan["run"]:
            assert item["why"].strip(), item["tool_id"]
            assert item["what_it_can_say"].strip(), item["tool_id"]
            assert item["limitation"].strip(), item["tool_id"]
        for item in plan["skip"]:
            assert item["why_not"].strip(), item["tool_id"]
            assert len(item["why_not"]) > 25, item["tool_id"]


def test_a_second_tool_for_the_same_job_says_what_it_adds(registry):
    """Where a capability has several tools, the second is not dropped because
    the first won: it is named with what it adds."""
    by_id, edge, _ = _plans(registry)
    run = {item["tool_id"]: item for item in edge["run"]}
    for tool_id in (
        "xss_stored",
        "s3_buckets_v84",
        "azure_blob_v100",
        "graphql_security_scanner_introspection_f",
        "wayback_machine_url_extractor_js_files_f",
        "subdomain_finder_via_certificate_transpa",
        "advanced_scanner",
        "cloud_metadata_ssrf_tester_aws_gcp_azure",
        "ipv6_http_range_scanner",
    ):
        assert tool_id in run, tool_id
        assert run[tool_id]["adds"].strip(), tool_id
        assert "same job as" in run[tool_id]["why"], tool_id


def test_the_capabilities_the_catalogue_can_serve_all_appear(registry):
    """CSRF, IDOR, OAuth, JWT, secrets, IPv6 and CORS were missing outright."""
    _, edge, plain = _plans(registry)
    served = {item["capability"] for item in edge["run"] + edge["skip"]}
    served |= {item["capability"] for item in plain["run"] + plain["skip"]}
    for capability in (
        "csrf",
        "idor",
        "oauth",
        "jwt",
        "secrets",
        "bundle_hygiene",
        "ipv6_http",
        "cors",
        "wordpress",
        "cloud_assets",
        "ports",
    ):
        assert capability in served, capability


def test_a_port_scanner_is_offered_only_where_it_can_speak(registry):
    _, edge, plain = _plans(registry)
    assert "port_scanner_v41_final" in {item["tool_id"] for item in edge["skip"]}
    assert "port_scanner_v41_final" in {item["tool_id"] for item in plain["run"]}
    refused = next(i for i in edge["skip"] if i["tool_id"] == "port_scanner_v41_final")
    assert "edge" in refused["why_not"]


def test_a_tool_that_needs_an_artefact_says_which_one(registry):
    _, edge, _ = _plans(registry)
    skipped = {item["tool_id"]: item["why_not"] for item in edge["skip"]}
    assert "APK" in skipped["android_manifest_audit"]
    assert "IPA" in skipped["ios_app_plist_audit"]
    assert "contract" in skipped["smart_contract_scanner_reentrancy_intege"]
    assert "token" in skipped["jwt_forge"]


def test_a_refusal_is_the_reason_that_fits_the_tool(registry):
    """SNMP is refused because the edge does not forward a UDP service on the
    origin, not because it reaches an edge address. One reason for the whole
    group would be the wrong fact about three of the four."""
    _, edge, _ = _plans(registry)
    refused = {item["tool_id"]: item["why_not"] for item in edge["skip"]}
    assert "UDP" in refused["snmp_community_tester"]
    assert "edge address" in refused["port_scanner_v41_final"]
    assert refused["snmp_community_tester"] != refused["port_scanner_v41_final"]
