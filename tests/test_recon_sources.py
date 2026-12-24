# -*- coding: utf-8 -*-
"""The recon chain: four states per source, and no step that reports a clean
zero for a question no provider answered.

Every test here is hermetic. The one place that would reach the network is
monkeypatched, so the suite never scans anything.
"""
from __future__ import annotations

import os

import pytest

from engine import recon
from engine.sources import asn as asn_source
from engine.sources import cdn, ct, dns_intel, endpoints, fingerprint, http, states, whattotest
from engine.sources.states import SourceOutcome


# ---------------------------------------------------------------- the states
@pytest.fixture(autouse=True)
def _identification_answer(policy_read_named_nothing):
    """The run starts; the identification gate has its own tests elsewhere.

    The engagement in these fixtures carries no policy text and the test
    deployment has no HackerOne key, so a recon run would be refused before the
    thing under test ran. tests/test_program_identification.py covers the gate.
    """
    return policy_read_named_nothing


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
    """The edge is one reason to withhold a port scan, and the contract another.

    A plain target does not lose the tool to the edge, so the edge reason is gone.
    What still withholds it is the contract: this tool asks for its host as an
    interactive prompt, which a run cannot answer.
    """
    report = {"edge": {"edge_only": False, "cdns": [], "waf": []}, "steps": {}}
    plan = whattotest.plan(report, _registry_tools())
    assert "port_scanner_v41_final" in {item["tool_id"] for item in plan["run"]}


# ---------------------------------------------------------- the whole chain
# The chain reads the program's own rule before its first request to the host, so a
# fixture that means to exercise the chain's steps has to give it a policy that permits
# them. This is AmazonVRP's published text: automation allowed, capped at 5 requests a
# second - a permitting program, quoted, rather than an unread one.
POLICY_TEXT = open(
    os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                 "data", "policies", "amazonvrp.md"), encoding="utf-8").read()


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
    report = recon.run("api.slack.com", program="amazonvrp", tools=_registry_tools(),
               policy=POLICY_TEXT)
    ledger = {item["id"]: item for item in report["sources"]}
    assert ledger["crt"]["state"] == states.BLOCKED
    assert "502" in ledger["crt"]["detail"]
    assert report["summary"]["sources_blocked"] == ["crt.sh"]
    assert report["steps"]["subdomains"]["state"] == states.ANSWERED
    assert report["steps"]["subdomains"]["partial"] is True


def test_every_step_carries_a_sentence(monkeypatch):
    _stub_chain(monkeypatch)
    report = recon.run("api.slack.com", program="amazonvrp", tools=_registry_tools(),
               policy=POLICY_TEXT)
    for name, step in report["steps"].items():
        assert step["sentence"].strip(), "step %s has no sentence" % name


def test_a_blocked_page_is_reported_as_blocked_in_both_steps(monkeypatch):
    _stub_chain(monkeypatch, page_state=states.BLOCKED)
    report = recon.run("api.slack.com", program="amazonvrp", tools=_registry_tools(),
               policy=POLICY_TEXT)
    assert report["steps"]["fingerprint"]["state"] == states.BLOCKED
    assert (
        "nothing was identified because nothing was served"
        in report["steps"]["fingerprint"]["sentence"].lower()
    )
    assert report["steps"]["fingerprint"]["technologies"] == []


def test_the_api_definition_reader_is_named_as_not_for_a_target():
    """`_api_spec` takes a document, not a host. The map says so, so the next
    person does not rediscover it as a missing entry."""
    ids = {tool_id for group in whattotest.NOT_FOR_A_TARGET for tool_id in group["ids"]}
    assert "_api_spec" in ids
    group = next(item for item in whattotest.NOT_FOR_A_TARGET if "_api_spec" in item["ids"])
    assert "definition" in group["why_not"]


def test_the_host_list_and_the_edge_are_context_not_findings(monkeypatch):
    """Three facts a reader cannot act on made the findings count say six when
    three of them were background. They stay in the report, without a severity."""
    _stub_chain(monkeypatch)
    report = recon.run("api.slack.com", program="amazonvrp", tools=_registry_tools(),
               policy=POLICY_TEXT)
    context = report["context"]
    titles = [item["title"] for item in context]
    assert any("host(s) discovered" in title for title in titles), titles
    assert any("network(s) behind" in title for title in titles), titles
    for item in context:
        assert item["severity"] is None, item["title"]
        assert item["context"] is True, item["title"]
        assert item["title"] and item["evidence"], item["title"]
    finding_titles = [item["title"] for item in report["findings"]]
    for title in titles:
        assert title not in finding_titles, title
    # The two findings a reader can act on are still findings.
    assert report["findings"], "the split took the real findings with it"
    for item in report["findings"]:
        assert item["severity"] in ("info", "low", "medium", "high", "critical"), item["title"]


def test_findings_match_the_shared_shape(monkeypatch):
    _stub_chain(monkeypatch)
    report = recon.run("api.slack.com", program="amazonvrp", tools=_registry_tools(),
               policy=POLICY_TEXT)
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
    first = recon.run("api.slack.com", program="amazonvrp", tools=_registry_tools(),
               policy=POLICY_TEXT)
    second = recon.run("api.slack.com", program="amazonvrp", tools=_registry_tools(),
               policy=POLICY_TEXT)
    assert [f["id"] for f in first["findings"]] == [f["id"] for f in second["findings"]]


def test_the_report_names_the_edge_it_saw(monkeypatch):
    _stub_chain(monkeypatch)
    report = recon.run("api.slack.com", program="amazonvrp", tools=_registry_tools(),
               policy=POLICY_TEXT)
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
def _capture_child(monkeypatch, called):
    """Intercept the chain's child and record the job the route handed it.

    The route runs the chain in a child now, so the report it returns is the
    child's last line of stdout and the run's parameters travel in the job. A
    test about what the route passed reads the job, not the in-process call.
    """
    import json as _json

    from engine import runner as runner_module

    def fake_run_tool(script_path=None, args=None, **kwargs):
        if kwargs.get("module") == "engine.recon_child":
            job = _json.loads(kwargs.get("stdin_data") or "{}")
            called.update(job)
            return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                    "stdout": _json.dumps({
                        "recon_version": "1",
                        "target": job.get("target"),
                        "steps": {},
                        "sources": [],
                        "summary": {},
                        "findings": [],
                    }) + "\n"}
        raise AssertionError("an unexpected run_tool call: %r" % (script_path,))

    monkeypatch.setattr(runner_module, "run_tool", fake_run_tool)
    return called


def test_the_route_answers_with_the_report(client, auth, monkeypatch):
    called = {}
    _capture_child(monkeypatch, called)
    response = client.post(
        "/api/recon",
        json={"target": "in-scope.test", "program": "test-program"},
        headers=auth,
    )
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "ok"
    assert body["result"]["recon_version"] == "1"
    assert called["target"] == "in-scope.test"
    assert called["program"] == "test-program"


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
        "graphql_security_scanner_introspection_f",
        "wayback_machine_url_extractor_js_files_f",
        "advanced_scanner",
        "cloud_metadata_ssrf_tester_aws_gcp_azure",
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
    edge_refused = {item["tool_id"]: item["why_not"] for item in edge["skip"]}
    assert "port_scanner_v41_final" in edge_refused
    assert "edge" in edge_refused["port_scanner_v41_final"]
    # A plain target keeps it, because its contract now hands the host over as a
    # positional and the run fills that.
    assert "port_scanner_v41_final" in {item["tool_id"] for item in plain["run"]}


def test_a_tool_the_run_cannot_give_a_target_is_refused_not_offered(registry):
    """Offering a check the run would then refuse reads as work that will happen.

    Each of these is in the catalogue and mapped to a capability, and none can be
    handed this run's target: one prompts for it, the rest take flags or a CIDR
    the run does not have. They are refused with the contract's own words.
    """
    _, edge, plain = _plans(registry)
    ids = ("s3_buckets_v84", "azure_blob_v100", "ipv6_http_range_scanner",
           "tcp_connect_scanner")
    for plan in (edge, plain):
        offered = {item["tool_id"] for item in plan["run"]}
        refused = {item["tool_id"]: item["why_not"] for item in plan["skip"]}
        for tool_id in ids:
            assert tool_id not in offered, tool_id
            assert tool_id in refused, tool_id
        assert any("cannot hand them the target" in note for note in plan["notes"])
    # With no edge in the way, the contract is the whole reason.
    plain_refused = {item["tool_id"]: item["why_not"] for item in plain["skip"]}
    for tool_id in ids:
        assert "cannot hand it the target" in plain_refused[tool_id], tool_id


def test_every_offered_tool_can_actually_be_given_the_target(registry):
    """The map's run list is only worth reading if each entry can be built."""
    from engine import pipeline

    _, edge, plain = _plans(registry)
    for plan in (edge, plain):
        for item in plan["run"]:
            built = pipeline.build_argv(item["tool_id"], "https://plain.test/")
            assert built["missing"] is None, (item["tool_id"], built["missing"])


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


# ------------------------------------------- endpoints become testable targets
def _endpoint(value, kind="path", method="GET", parameters=None, state="referenced",
              source_url="https://h.example/app.js"):
    return {
        "value": value,
        "kind": kind,
        "method": method,
        "source_url": source_url,
        "state": state,
        "parameters": parameters or [],
    }


def _param(name, where="query", confidence="observed"):
    return {"name": name, "in": where, "confidence": confidence, "source": "test"}


def test_a_form_gives_up_its_fields():
    body = (
        '<form action="/login" method="post">'
        '<input type="hidden" name="csrf_token" value="x">'
        '<input name="email"><input name="password" type="password">'
        "</form>"
    )
    found = endpoints.forms(body, "https://h.example/")
    assert len(found) == 1
    form = found[0]
    assert form["value"] == "/login"
    assert form["method"] == "POST"
    assert [item["name"] for item in form["parameters"]] == ["csrf_token", "email", "password"]
    assert all(item["confidence"] == "observed" for item in form["parameters"])


def test_a_json_body_key_is_read_as_a_parameter():
    body = 'fetch("/api/v1/orders", {method: "POST", body: JSON.stringify({order_id: 1, note: "x"})})'
    found = endpoints.from_bundle(body, "https://h.example/app.js", "h.example")
    entry = next(item for item in found if item["value"] == "/api/v1/orders")
    assert entry["method"] == "POST"
    names = {(item["name"], item["in"]) for item in entry["parameters"]}
    assert ("order_id", "body") in names
    assert ("note", "body") in names


def test_a_path_segment_standing_for_an_id_is_inferred_not_observed():
    found = endpoints.path_parameters("/api/v1/users/{id}/orders")
    assert found[0]["name"] == "id"
    assert found[0]["in"] == "path"
    assert found[0]["confidence"] == "inferred"
    # A bare number names nothing, so it is reported by position, not invented.
    bare = endpoints.path_parameters("/api/v1/users/42")
    assert bare[0]["name"] == "segment4"
    assert bare[0]["confidence"] == "inferred"


def test_two_links_to_one_path_are_one_endpoint_with_two_parameters():
    entries = endpoints._dedupe(
        [
            {"value": "/contact?campaign=a", "kind": "path", "source_url": "u1", "method": "GET",
             "parameters": endpoints.query_parameters("/contact?campaign=a")},
            {"value": "/contact?campaign=b&from_nav=1", "kind": "path", "source_url": "u2",
             "method": "GET",
             "parameters": endpoints.query_parameters("/contact?campaign=b&from_nav=1")},
        ]
    )
    assert len(entries) == 1
    assert entries[0]["value"] == "/contact"
    assert [item["name"] for item in entries[0]["parameters"]] == ["campaign", "from_nav"]


def _plan_step(*endpoints_found):
    return {"endpoints": list(endpoints_found), "count": len(endpoints_found), "state": "answered"}


def _routing_tools():
    return _registry_tools() + [
        {"id": "idor_test", "name": "IDOR", "category": "API"},
        {"id": "csrf_tester_token_presence_token_validat", "name": "CSRF", "category": "Web"},
        {"id": "ssrf_fetch_probe", "name": "SSRF", "category": "Web"},
        {"id": "open_redirect_advanced_30_bypass_payload", "name": "Redirect", "category": "Web"},
        {"id": "xss_reflected", "name": "XSS", "category": "Web"},
        {"id": "rest_api_fuzzer_endpoint_discovery_metho", "name": "REST", "category": "API"},
        {"id": "gql_assessor", "name": "GraphQL", "category": "Web"},
        {"id": "sqli", "name": "SQLi", "category": "Web"},
        {"id": "bypass_403", "name": "403", "category": "Web"},
        {"id": "open_redirect", "name": "Redirect plain", "category": "Web"},
    ]


def test_the_plan_routes_each_shape_to_the_tool_that_tests_it():
    step = _plan_step(
        _endpoint("/api/users", "api_endpoint", "GET", [_param("id")]),
        _endpoint("/login", "form", "POST", [_param("csrf_token", "body")]),
        _endpoint("/api/fetch", "api_endpoint", "GET", [_param("url")]),
        _endpoint("/auth", "api_endpoint", "GET", [_param("redirect_uri")]),
        _endpoint("/search", "api_endpoint", "GET", [_param("q")]),
    )
    result = whattotest.test_plan(
        step, _routing_tools(), {"edge_only": True}, host="h.example", apex="h.example"
    )
    routed = {(item["endpoint"], item["parameter"]): item["tool_id"] for item in result["entries"]}
    assert routed[("/api/users", "id")] == "idor_test"
    assert routed[("/login", "csrf_token")] == "csrf_tester_token_presence_token_validat"
    assert routed[("/api/fetch", "url")] == "ssrf_fetch_probe"
    assert routed[("/auth", "redirect_uri")] == "open_redirect_advanced_30_bypass_payload"
    assert routed[("/search", "q")] == "xss_reflected"
    for item in result["entries"]:
        assert item["check"] and item["why"]


def test_an_endpoint_on_another_host_is_never_offered():
    step = _plan_step(
        _endpoint("https://www.googletagmanager.com/gtm.js", "url", "GET", [_param("id")]),
        _endpoint("https://slack.com/login", "api_endpoint", "GET", [_param("next")]),
    )
    result = whattotest.test_plan(
        step, _routing_tools(), {"edge_only": True}, host="slack.com", apex="slack.com"
    )
    offered = [item["endpoint"] for item in result["entries"]]
    assert all("googletagmanager" not in value for value in offered)
    assert result["third_party_endpoints"] == 1


def test_an_endpoint_nothing_can_test_is_named_as_untestable():
    step = _plan_step(_endpoint("/pricing", "path", "GET", []))
    result = whattotest.test_plan(
        step, _routing_tools(), {"edge_only": True}, host="h.example", apex="h.example"
    )
    assert result["entries"] == []
    assert result["untestable_total"] == 1
    assert "no parameter" in result["untestable"][0]["why_not"]


def test_a_json_body_key_nothing_can_send_is_untestable():
    step = _plan_step(_endpoint("/api/orders", "api_endpoint", "POST", [_param("note", "body")]))
    result = whattotest.test_plan(
        step, _routing_tools(), {"edge_only": True}, host="h.example", apex="h.example"
    )
    assert result["entries"] == []
    assert "JSON body" in result["untestable"][0]["why_not"]


def test_a_tracking_parameter_is_not_offered_as_a_test():
    step = _plan_step(_endpoint("/pricing", "path", "GET", [_param("_gl"), _param("utm_source")]))
    result = whattotest.test_plan(
        step, _routing_tools(), {"edge_only": True}, host="h.example", apex="h.example"
    )
    assert result["entries"] == []
    assert all("tracking" in item["why_not"] for item in result["untestable"])


def test_the_plan_says_which_endpoints_answered_and_which_were_referenced():
    step = _plan_step(
        _endpoint("/a", "api_endpoint", "GET", [_param("q")], state="confirmed"),
        _endpoint("/b", "api_endpoint", "GET", [_param("q")], state="referenced"),
    )
    result = whattotest.test_plan(
        step, _routing_tools(), {"edge_only": False}, host="h.example", apex="h.example"
    )
    states = {item["endpoint"]: item["endpoint_state"] for item in result["entries"]}
    assert states == {"/a": "confirmed", "/b": "referenced"}
    assert any("only referenced" in note for note in result["notes"])


def test_the_plan_puts_a_confirmed_endpoint_before_a_referenced_one():
    step = _plan_step(
        _endpoint("/referenced", "path", "GET", [_param("q")], state="referenced"),
        _endpoint("/confirmed", "path", "GET", [_param("q")], state="confirmed"),
    )
    result = whattotest.test_plan(
        step, _routing_tools(), {"edge_only": False}, host="h.example", apex="h.example"
    )
    assert result["entries"][0]["endpoint"] == "/confirmed"
    assert [item["rank"] for item in result["entries"]] == [1, 2]


def test_the_endpoint_step_still_carries_what_the_page_reads(monkeypatch):
    """The report shape stays backwards compatible: value, kind, source_url and
    host on every endpoint, and a state and sentence on the step."""
    page = http.Answer(
        url="https://h.example/",
        state=states.ANSWERED,
        status=200,
        body='<form action="/login" method="post"><input name="user"></form>'
        '<script src="/app.js"></script><a href="/api/v2/users?id=1">u</a>',
        headers={"content-type": "text/html"},
        final_url="https://h.example/",
    )
    bundle = http.Answer(
        url="https://h.example/app.js",
        state=states.ANSWERED,
        status=200,
        body='fetch("/api/v3/orders?limit=10")',
        headers={"content-type": "application/javascript"},
        final_url="https://h.example/app.js",
    )

    def fake_fetch(url, **kwargs):
        return bundle if url.endswith(".js") else page

    monkeypatch.setattr(endpoints.http, "fetch", fake_fetch)
    result = endpoints.extract("h.example")
    assert result["state"] == states.ANSWERED
    assert result["sentence"]
    assert result["with_parameters"] >= 2
    for entry in result["endpoints"]:
        assert {"value", "kind", "source_url", "host", "method", "parameters", "state"} <= set(entry)
    by_value = {entry["value"]: entry for entry in result["endpoints"]}
    assert by_value["/login"]["method"] == "POST"
    assert [item["name"] for item in by_value["/login"]["parameters"]] == ["user"]
    assert by_value["/api/v2/users"]["parameters"][0]["name"] == "id"


# ------------------------------------------------- does the path answer
def _step(entries):
    return {
        "endpoints": entries,
        "count": len(entries),
        "with_parameters": sum(1 for item in entries if item.get("parameters")),
        "state": states.ANSWERED,
        "sentence": "candidate endpoints",
        "outcomes": [],
    }


def _entry(value, kind="path", host="h.example", method="GET", parameters=None, state="referenced"):
    return {
        "value": value,
        "kind": kind,
        "host": host,
        "method": method,
        "parameters": list(parameters or []),
        "state": state,
        "source_url": "https://h.example/",
    }


def _answer(url, status=200, location="", content_type="text/html", state=None, detail=""):
    headers = {"content-type": content_type}
    if location:
        headers["location"] = location
    if state is None:
        if status in (401, 403, 407, 429):
            state = states.BLOCKED
        elif 200 <= status < 400:
            state = states.ANSWERED
        else:
            state = states.COULD_NOT_ASK
    return http.Answer(
        url=url, state=state, status=status, headers=headers, final_url=url, detail=detail
    )


class _Recorder:
    """A fetcher that answers from a table and remembers every call."""

    def __init__(self, answers=None, default_status=404):
        self.calls = []
        self.answers = answers or {}
        self.default_status = default_status

    def __call__(self, url, **kwargs):
        self.calls.append({"url": url, "kwargs": kwargs})
        return self.answers.get(url) or _answer(url, status=self.default_status)


def test_one_request_per_path_and_the_status_is_recorded():
    step = _step([_entry("/pricing"), _entry("/api/v1/users", kind="api_endpoint")])
    fetcher = _Recorder(
        {
            "https://h.example/pricing": _answer("https://h.example/pricing", status=200),
            "https://h.example/api/v1/users": _answer("https://h.example/api/v1/users", status=404),
        }
    )
    summary = endpoints.confirm_paths(step, host="h.example", delay=0, fetcher=fetcher)
    assert [call["url"] for call in fetcher.calls] == [
        "https://h.example/api/v1/users",
        "https://h.example/pricing",
    ]
    for call in fetcher.calls:
        assert call["kwargs"]["retries"] == 0
        assert call["kwargs"]["allow_redirects"] is False
        assert "?" not in call["url"]
    assert summary["attempted"] == 2
    assert summary["answered"] == 1
    assert summary["not_found"] == 1
    by_value = {entry["value"]: entry for entry in step["endpoints"]}
    assert by_value["/pricing"]["existence"] == "answered"
    assert by_value["/pricing"]["route"]["status"] == 200
    assert by_value["/pricing"]["route"]["content_type"] == "text/html"
    assert by_value["/api/v1/users"]["existence"] == "not_found"
    assert by_value["/api/v1/users"]["route"]["status"] == 404


def test_a_redirect_is_followed_once_and_the_row_rests_on_what_came_back():
    """A 301 is a pointer, not an answer: the follow is what the row is judged on."""
    step = _step([_entry("/mweb-signin-start")])
    fetcher = _Recorder(
        {
            "https://h.example/mweb-signin-start": _answer(
                "https://h.example/mweb-signin-start",
                status=302,
                location="https://h.example/login?next=%2Fmweb-signin-start",
            ),
            "https://h.example/login?next=%2Fmweb-signin-start": _answer(
                "https://h.example/login?next=%2Fmweb-signin-start", status=200
            ),
        }
    )
    summary = endpoints.confirm_paths(step, host="h.example", delay=0, fetcher=fetcher)
    entry = step["endpoints"][0]
    assert entry["route"]["status"] == 302
    assert entry["route"]["location"].endswith("%2Fmweb-signin-start")
    assert entry["route"]["lands_on"] == "login"
    assert entry["route"]["followed"]["status"] == 200
    assert entry["existence"] == "answered"
    assert entry["state"] == "confirmed"
    assert [call["url"] for call in fetcher.calls] == [
        "https://h.example/mweb-signin-start",
        "https://h.example/login?next=%2Fmweb-signin-start",
    ]
    assert summary["followed"] == 1
    assert summary["requests"] == 2


def test_a_redirect_that_redirects_again_is_not_confirmed():
    step = _step([_entry("/graphql")])
    fetcher = _Recorder(
        {
            "https://h.example/graphql": _answer(
                "https://h.example/graphql", status=301, location="/v2/graphql"
            ),
            "https://h.example/v2/graphql": _answer(
                "https://h.example/v2/graphql", status=301, location="/v3/graphql"
            ),
        }
    )
    summary = endpoints.confirm_paths(step, host="h.example", delay=0, fetcher=fetcher)
    entry = step["endpoints"][0]
    assert entry["existence"] == "redirected"
    assert entry["route"]["followed"]["status"] == 301
    # One follow, never a chain: the third hop is not requested.
    assert [call["url"] for call in fetcher.calls] == [
        "https://h.example/graphql",
        "https://h.example/v2/graphql",
    ]
    assert entry["state"] == "referenced"
    assert summary["redirected"] == 1
    assert "still redirected after one follow" in summary["sentence"]


def test_a_redirect_to_another_host_is_not_followed_and_not_confirmed():
    step = _step([_entry("/v2/")])
    fetcher = _Recorder(
        {
            "https://h.example/v2/": _answer(
                "https://h.example/v2/", status=301, location="https://elsewhere.example/v2/"
            )
        }
    )
    summary = endpoints.confirm_paths(step, host="h.example", delay=0, fetcher=fetcher)
    entry = step["endpoints"][0]
    assert [call["url"] for call in fetcher.calls] == ["https://h.example/v2/"]
    assert entry["route"]["followed"]["status"] is None
    assert "another host" in entry["route"]["followed"]["detail"]
    assert entry["state"] == "referenced"
    assert summary["followed"] == 0


def test_a_challenge_page_served_with_a_200_is_a_refusal_not_an_answer():
    step = _step([_entry("/admin")])
    fetcher = _Recorder(
        {
            "https://h.example/admin": _answer(
                "https://h.example/admin",
                status=200,
                state=states.BLOCKED,
                detail="a challenge page instead of the site (just a moment)",
            )
        }
    )
    endpoints.confirm_paths(step, host="h.example", delay=0, fetcher=fetcher)
    entry = step["endpoints"][0]
    assert entry["existence"] == "refused"
    assert entry["route"]["status"] == 200


def test_a_path_on_another_host_is_never_requested():
    step = _step(
        [
            _entry("https://www.googletagmanager.com/gtm.js", kind="url", host="www.googletagmanager.com"),
            _entry("https://api.h.example/v1/x", kind="api_endpoint", host="api.h.example"),
            _entry("/pricing"),
        ]
    )
    fetcher = _Recorder({"https://h.example/pricing": _answer("https://h.example/pricing")})
    endpoints.confirm_paths(step, host="h.example", delay=0, fetcher=fetcher)
    assert [call["url"] for call in fetcher.calls] == ["https://h.example/pricing"]


def test_a_post_route_and_a_query_string_are_not_requested():
    step = _step(
        [
            _entry("/login", method="POST"),
            _entry("/search?q=1"),
            _entry("/already", state="confirmed"),
            _entry("/static/app.js"),
        ]
    )
    fetcher = _Recorder()
    summary = endpoints.confirm_paths(step, host="h.example", delay=0, fetcher=fetcher)
    assert fetcher.calls == []
    assert summary["attempted"] == 0
    assert summary["state"] == "not_checked"


def test_the_cap_is_respected_and_the_rest_are_counted():
    step = _step([_entry("/p%d" % index) for index in range(5)])
    fetcher = _Recorder()
    summary = endpoints.confirm_paths(step, host="h.example", limit=2, delay=0, fetcher=fetcher)
    assert len(fetcher.calls) == 2
    assert summary["attempted"] == 2
    assert summary["over_cap"] == 3
    unchecked = [entry for entry in step["endpoints"] if entry.get("existence") != "not_found"]
    assert len(unchecked) == 3


def test_the_wait_is_paid_between_requests_and_never_before_the_first():
    step = _step([_entry("/a"), _entry("/b"), _entry("/c")])
    waits = []
    endpoints.confirm_paths(
        step, host="h.example", delay=1.5, fetcher=_Recorder(), sleeper=waits.append
    )
    assert waits == [1.5, 1.5]


def test_a_forbidden_program_gets_no_request_at_all():
    step = _step([_entry("/pricing")])
    called = []

    def fetcher(url, **kwargs):  # pragma: no cover - it must never run
        called.append(url)
        return _answer(url)

    profile = {
        "handle": "strictco",
        "name": "StrictCo",
        "automation": {
            "state": "forbidden",
            "quote": "Do not use automated tools or scanners against our assets.",
            "section": "Rules",
        },
    }
    summary = recon._confirm_routes(
        step,
        "h.example",
        program="strictco",
        profile=profile,
        policy="Do not use automated tools or scanners against our assets.",
        verify=True,
        limit=10,
        delay=0,
        timeout=5,
    )
    assert called == []
    assert summary["state"] == "not_checked"
    assert summary["reason"] == "program_forbidden"
    assert "automated tools or scanners" in summary["sentence"]
    assert summary["posture"]["status"] == "blocked"
    assert step["endpoints"][0].get("existence") is None


def test_a_program_that_only_closes_unvalidated_reports_is_allowed():
    profile = {
        "handle": "slack",
        "name": "Slack",
        "automation": {
            "state": "needs_validation",
            "quote": "Sending vulnerability reports using automated tools without validation",
            "section": "Non-Qualifying Vulnerabilities",
        },
    }
    posture = recon._posture("slack", profile, None)
    assert posture["status"] == "allowed"
    assert posture["needs_validation"] is True
    assert "without validation" in posture["sentence"]


def test_a_stated_rate_sets_the_wait_and_a_silent_policy_uses_the_default():
    stated = {"request_rate": {"quote": "Please send no more than 10 requests per minute."}}
    assert recon._route_delay(stated) == 6.0
    faster = {"request_rate": {"quote": "5 requests per second is fine"}}
    assert recon._route_delay(faster) == 0.2
    assert recon._route_delay({}) == recon.DEFAULT_ROUTE_DELAY
    assert recon._route_delay(None) == recon.DEFAULT_ROUTE_DELAY


def test_what_answered_ranks_above_what_was_never_asked_and_404_sits_below_both():
    step = _step(
        [
            dict(
                _entry("/answered", parameters=[{"name": "next", "in": "query", "confidence": "observed", "source": "a link"}]),
                state="confirmed",
                existence="answered",
                route={"state": "answered", "status": 200, "location": ""},
            ),
            dict(
                _entry("/unchecked", parameters=[{"name": "next", "in": "query", "confidence": "observed", "source": "a link"}]),
                existence="unchecked",
            ),
            dict(
                _entry("/gone", parameters=[{"name": "next", "in": "query", "confidence": "observed", "source": "a link"}]),
                existence="not_found",
                route={"state": "not_found", "status": 404, "location": ""},
            ),
        ]
    )
    plan = whattotest.test_plan(
        step,
        [{"id": "open_redirect_advanced_30_bypass_payload", "name": "Redirect", "status": "live"}],
        {},
        host="h.example",
        apex="h.example",
        routes={"state": "checked", "attempted": 3, "answered": 1, "not_found": 1},
    )
    order = [entry["endpoint"] for entry in plan["entries"]]
    assert order[0] == "/answered"
    assert order[-1] == "/gone"
    assert plan["entries"][0]["existence"] == "answered"
    assert plan["entries"][0]["route_status"] == 200
    assert plan["entries"][0]["endpoint_state"] == "confirmed"
    assert plan["answered_endpoints"] == 1
    assert plan["not_found_endpoints"] == 1
    assert any("came back 404" in note for note in plan["notes"])


def test_the_plan_says_when_the_cap_left_paths_unasked():
    step = _step([_entry("/a", parameters=[{"name": "next", "in": "query", "confidence": "observed", "source": "a link"}])])
    plan = whattotest.test_plan(
        step,
        [{"id": "open_redirect_advanced_30_bypass_payload", "name": "Redirect", "status": "live"}],
        {},
        host="h.example",
        apex="h.example",
        routes={"state": "checked", "attempted": 1, "answered": 1, "over_cap": 4},
    )
    assert any("over this run's cap" in note for note in plan["notes"])


def test_the_plan_says_a_forbidden_program_was_never_asked():
    step = _step([_entry("/a", parameters=[{"name": "next", "in": "query", "confidence": "observed", "source": "a link"}])])
    plan = whattotest.test_plan(
        step,
        [{"id": "open_redirect_advanced_30_bypass_payload", "name": "Redirect", "status": "live"}],
        {},
        host="h.example",
        apex="h.example",
        routes={
            "state": "not_checked",
            "reason": "program_forbidden",
            "attempted": 0,
            "posture": {"status": "blocked", "sentence": "Do not use automated tools."},
        },
    )
    assert any("prohibit automated testing" in note for note in plan["notes"])
    assert any("Do not use automated tools." in note for note in plan["notes"])


def test_an_answer_promotes_the_entry_and_a_404_does_not():
    step = _step([_entry("/here"), _entry("/gone")])
    fetcher = _Recorder(
        {
            "https://h.example/here": _answer("https://h.example/here", status=302, location="/login"),
            "https://h.example/login": _answer("https://h.example/login", status=200),
            "https://h.example/gone": _answer("https://h.example/gone", status=404),
        }
    )
    endpoints.confirm_paths(step, host="h.example", delay=0, fetcher=fetcher)
    by_value = {entry["value"]: entry for entry in step["endpoints"]}
    assert by_value["/here"]["state"] == "confirmed"
    assert by_value["/here"]["existence"] == "answered"
    assert by_value["/here"]["route"]["status"] == 302
    assert by_value["/here"]["route"]["followed"]["status"] == 200
    assert by_value["/gone"]["state"] == "referenced"
    assert by_value["/gone"]["existence"] == "not_found"


def test_a_path_the_plan_wants_is_asked_about_before_one_it_has_no_use_for():
    step = _step([_entry("/412"), _entry("/pricing"), _entry("/contact")])
    fetcher = _Recorder()
    endpoints.confirm_paths(
        step,
        host="h.example",
        limit=2,
        delay=0,
        fetcher=fetcher,
        priority=["/contact", "/pricing"],
    )
    assert [call["url"] for call in fetcher.calls] == [
        "https://h.example/contact",
        "https://h.example/pricing",
    ]


def test_the_route_passes_the_route_cap_and_the_policy_to_the_chain(client, auth, monkeypatch):
    seen = {}
    _capture_child(monkeypatch, seen)
    response = client.post(
        "/api/recon",
        json={"target": "in-scope.test", "program": "test-program", "max_route_checks": 999},
        headers=auth,
    )
    assert response.status_code == 200
    assert seen["max_route_checks"] == 50
    assert "policy" in seen


def test_a_route_cap_that_is_not_a_number_is_refused(client, auth):
    response = client.post(
        "/api/recon",
        json={"target": "in-scope.test", "program": "test-program", "max_route_checks": "many"},
        headers=auth,
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["code"] == "invalid_request"


def test_a_cap_of_zero_turns_the_check_off():
    step = _step([_entry("/pricing")])
    summary = recon._confirm_routes(
        step,
        "h.example",
        program=None,
        profile=None,
        policy=None,
        verify=True,
        limit=0,
        delay=0,
        timeout=5,
    )
    assert summary["state"] == "not_checked"
    assert summary["attempted"] == 0


def test_a_program_whose_rules_were_not_read_gets_no_request_without_the_attested_flag():
    step = _step([_entry("/pricing")])
    called = []

    def fetcher(url, **kwargs):  # pragma: no cover - it must never run
        called.append(url)
        return _answer(url)

    summary = recon._confirm_routes(
        step,
        "h.example",
        program="unread-program",
        profile=None,
        policy=None,
        verify=True,
        limit=10,
        delay=0,
        timeout=5,
        fetcher=fetcher,
    )
    assert called == []
    assert summary["state"] == "not_checked"
    assert summary["reason"] == "rules_unread"
    assert summary["attested"] is False
    assert "rules were not read" in summary["sentence"]
    assert step["endpoints"][0].get("existence") is None


def test_an_unread_program_is_asked_only_as_an_attested_run_and_says_so():
    step = _step([_entry("/pricing")])
    fetcher = _Recorder({"https://h.example/pricing": _answer("https://h.example/pricing")})
    summary = recon._confirm_routes(
        step,
        "h.example",
        program="unread-program",
        profile=None,
        policy=None,
        verify=True,
        limit=10,
        delay=0,
        timeout=5,
        allow_attested=True,
        fetcher=fetcher,
    )
    assert [call["url"] for call in fetcher.calls] == ["https://h.example/pricing"]
    assert summary["attested"] is True
    assert "attested run" in summary["sentence"]
    plan = whattotest.test_plan(
        step,
        [{"id": "xss_reflected", "name": "XSS", "status": "live"}],
        {},
        host="h.example",
        apex="h.example",
        routes=summary,
    )
    assert any("attested run" in note for note in plan["notes"])
    assert any("rules were not read" in note for note in plan["notes"])


def test_a_plan_larger_than_the_cap_spends_every_slot_on_plan_paths():
    step = _step(
        [_entry("/plan-a"), _entry("/plan-b"), _entry("/plan-c"), _entry("/junk-1"), _entry("/junk-2")]
    )
    fetcher = _Recorder()
    endpoints.confirm_paths(
        step,
        host="h.example",
        limit=3,
        delay=0,
        fetcher=fetcher,
        priority=["/plan-a", "/plan-b", "/plan-c"],
    )
    asked = [call["url"] for call in fetcher.calls]
    assert asked == [
        "https://h.example/plan-a",
        "https://h.example/plan-b",
        "https://h.example/plan-c",
    ]


# ------------------------------------------------------ the test-account session
SESSION = {
    "label": "acme test account",
    "program": "test-program",
    "host": "h.example",
    "account_owned": True,
    "cookies": {"session": "ZZTOPSECRET-cookie"},
    "headers": {"X-Test-Account": "acme"},
}


def test_the_page_and_its_bundles_are_fetched_with_the_session():
    page = http.Answer(
        url="https://h.example/",
        state=states.ANSWERED,
        status=200,
        body='<html><script src="/static/app.js"></script><a href="/pricing">p</a></html>',
        headers={"content-type": "text/html"},
        final_url="https://h.example/",
    )
    bundle = http.Answer(
        url="https://h.example/static/app.js",
        state=states.ANSWERED,
        status=200,
        body='fetch("/api/v3/orders")',
        headers={"content-type": "application/javascript"},
        final_url="https://h.example/static/app.js",
    )
    seen = []

    def fake_fetch(url, **kwargs):
        seen.append((url, dict(kwargs.get("headers") or {})))
        return bundle if url.endswith(".js") else page

    import engine.sources.endpoints as endpoints_module

    original = endpoints_module.http.fetch
    endpoints_module.http.fetch = fake_fetch
    try:
        result = endpoints.extract("h.example", session=SESSION)
    finally:
        endpoints_module.http.fetch = original

    assert len(seen) >= 2
    for url, headers in seen:
        assert headers.get("X-Test-Account") == "acme", url
        assert "ZZTOPSECRET-cookie" in headers.get("Cookie", ""), url
    assert "with the session acme test account" in result["outcomes"][0].detail


def test_a_route_check_carries_the_session():
    step = _step([_entry("/pricing")])
    fetcher = _Recorder({"https://h.example/pricing": _answer("https://h.example/pricing")})
    endpoints.confirm_paths(step, host="h.example", delay=0, fetcher=fetcher, session=SESSION)
    headers = fetcher.calls[0]["kwargs"]["headers"]
    assert headers.get("X-Test-Account") == "acme"
    assert "ZZTOPSECRET-cookie" in headers.get("Cookie", "")


def test_the_report_describes_the_session_by_label_and_never_by_material():
    step = _step([_entry("/pricing")])
    fetcher = _Recorder({"https://h.example/pricing": _answer("https://h.example/pricing")})
    summary = recon._confirm_routes(
        step,
        "h.example",
        program=None,
        # The permission has to be a permission for automation: a policy that
        # welcomes testing without naming tools is silence about them, and a run
        # on silence is refused before a session is ever described.
        profile={"handle": "acme", "name": "Acme",
                 "automation": {"state": "allowed",
                                "quote": "Automated scanning is welcome."}},
        policy="Automated scanning is welcome. Report anything you find.",
        verify=True,
        limit=10,
        delay=0,
        timeout=5,
        fetcher=fetcher,
        session=SESSION,
    )
    note = summary["session"]
    assert note["label"] == "acme test account"
    assert note["used"] is True
    assert set(note) == {"label", "program", "host", "account_owned", "used"}
    blob = repr(summary)
    assert "ZZTOPSECRET" not in blob
    plan = whattotest.test_plan(
        step,
        [{"id": "xss_reflected", "name": "XSS", "status": "live"}],
        {},
        host="h.example",
        apex="h.example",
        routes=summary,
    )
    assert any("session acme test account" in note for note in plan["notes"])
