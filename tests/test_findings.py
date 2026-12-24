# -*- coding: utf-8 -*-
"""The finding model: one shape every tool's output lands in, and one report block."""
from __future__ import annotations

import pytest

from engine import findings


ASSET = {"program": "alpha", "type": "exact", "value": "alpha.test"}
TOOL = {"id": "http_security_header_scanner", "version": "1.2"}


@pytest.fixture(autouse=True)
def _identification_answer(policy_read_named_nothing):
    """The run starts; the identification gate has its own tests elsewhere."""
    return policy_read_named_nothing


def _finding(**overrides):
    base = dict(
        title="Missing Content-Security-Policy header",
        target="https://alpha.test/",
        asset=ASSET,
        tool=TOOL,
        severity="medium",
        confidence="certain",
        checked="Requested the homepage and read the response headers",
        why_it_matters="A missing CSP lets an injected script run in the user's session",
        remediation="Send a Content-Security-Policy header that allows only the sources the app needs",
        evidence_items=[findings.evidence("response", "GET / headers", "HTTP/1.1 200 OK\nserver: nginx")],
        kind="missing-header",
        detail="content-security-policy",
    )
    base.update(overrides)
    return findings.make_finding(**base)


def test_a_finding_carries_the_fields_a_report_needs():
    finding = _finding()
    for field in ("id", "fingerprint", "title", "severity", "confidence", "target",
                  "asset", "tool", "sources", "checked", "why_it_matters",
                  "remediation", "evidence", "report", "first_seen", "last_seen"):
        assert field in finding, field
    assert finding["id"].startswith("f_")
    assert finding["sources"][0]["tool_id"] == TOOL["id"]
    assert finding["evidence"][0]["kind"] == "response"


def test_the_id_is_stable_for_the_same_finding():
    assert _finding()["id"] == _finding()["id"]


def test_an_unknown_severity_word_does_not_get_promoted():
    assert findings.normalise_severity("nagging") == "info"
    assert findings.normalise_severity("MODERATE") == "medium"
    assert findings.normalise_severity("Crit") == "critical"
    assert findings.normalise_severity(None) == "info"


def test_two_tools_reporting_one_thing_are_one_finding():
    first = _finding(severity="low")
    second = findings.make_finding(
        title="Content-Security-Policy header absent",
        target="https://alpha.test/",
        asset=ASSET,
        tool={"id": "websecscanner", "version": "3.0"},
        severity="high",
        confidence="firm",
        evidence_items=[findings.evidence("request", "GET /", "GET / HTTP/1.1")],
        kind="missing-header",
        detail="content-security-policy",
    )
    merged = findings.dedupe([first, second])
    assert len(merged) == 1
    only = merged[0]
    # Both sources are listed, the worse severity wins, and both proofs survive.
    assert {source["tool_id"] for source in only["sources"]} == {TOOL["id"], "websecscanner"}
    assert only["severity"] == "high"
    assert len(only["evidence"]) == 2


def test_the_same_finding_on_two_targets_stays_two_findings():
    a = _finding(target="https://a.alpha.test/")
    b = _finding(target="https://b.alpha.test/")
    assert len(findings.dedupe([a, b])) == 2


def test_dedupe_keeps_the_earliest_and_latest_sighting():
    early = _finding(first_seen="2026-12-01T10:00:00Z", last_seen="2026-12-01T10:00:00Z")
    late = _finding(first_seen="2026-12-18T09:00:00Z", last_seen="2026-12-18T09:00:00Z")
    merged = findings.dedupe([late, early])[0]
    assert merged["first_seen"] == "2026-12-01T10:00:00Z"
    assert merged["last_seen"] == "2026-12-18T09:00:00Z"


def test_findings_sort_worst_first():
    items = [_finding(severity="low", title="b"), _finding(severity="critical", title="a"),
             _finding(severity="info", title="c")]
    assert [item["severity"] for item in findings.sort_findings(items)] == [
        "critical", "low", "info"]


def test_the_report_block_is_a_markdown_submission():
    block = findings.report_block(_finding())
    assert block.startswith("## Missing Content-Security-Policy header")
    for heading in ("### Summary", "### Steps to reproduce", "### Impact",
                    "### Remediation", "### Evidence"):
        assert heading in block, heading
    assert "- Severity: medium" in block
    assert "- Program: alpha" in block
    assert "- Scope asset: alpha.test (exact)" in block
    assert "HTTP/1.1 200 OK" in block
    assert "```" in block


def test_a_tool_that_found_nothing_produces_no_finding():
    assert findings.from_tool_output(TOOL, "alpha.test", {"findings": []}) == []
    assert findings.from_tool_output(TOOL, "alpha.test", {"status": "ok"}) == []
    assert findings.from_tool_output(TOOL, "alpha.test", {}) == []
    assert findings.from_tool_output(TOOL, "alpha.test", "not a dict") == []
    # A check that ran and was clean is not a finding either.
    assert findings.from_tool_output(
        TOOL, "alpha.test", {"findings": [{"title": "TLS", "status": "safe"}]}
    ) == []


def test_a_tools_own_words_land_in_the_model():
    parsed = {
        "checked": "Read the response headers of the homepage",
        "findings": [
            {"name": "Server version disclosed", "risk": "low",
             "description": "server: nginx/1.18.0",
             "recommendation": "Hide the version in the Server header",
             "impact": "Tells an attacker which version to try"},
        ],
    }
    found = findings.from_tool_output(TOOL, "https://alpha.test/", parsed, asset=ASSET,
                                      seen_at="2026-12-18T12:00:00Z")
    assert len(found) == 1
    only = found[0]
    assert only["title"] == "Server version disclosed"
    assert only["severity"] == "low"
    assert only["checked"] == "Read the response headers of the homepage"
    assert only["remediation"] == "Hide the version in the Server header"
    assert only["why_it_matters"] == "Tells an attacker which version to try"
    assert only["asset"]["program"] == "alpha"
    assert only["last_seen"] == "2026-12-18T12:00:00Z"
    assert "server: nginx/1.18.0" in only["evidence"][0]["excerpt"]


def test_two_tools_output_becomes_one_finding_list():
    one = findings.from_tool_output(
        {"id": "crtsh", "version": "1"}, "alpha.test",
        {"findings": [{"title": "Exposed admin panel", "severity": "high",
                       "path": "/admin", "kind": "exposed-panel"}]})
    two = findings.from_tool_output(
        {"id": "websecscanner", "version": "3"}, "alpha.test",
        {"findings": [{"title": "Admin panel reachable without auth", "severity": "medium",
                       "url": "/admin", "kind": "exposed-panel", "detail": "/admin"}]})
    merged = findings.dedupe(one + two)
    assert len(merged) == 1
    assert merged[0]["severity"] == "high"
    assert len(merged[0]["sources"]) == 2


# ------------------------------------------------------- routes carry findings
def test_a_tool_run_returns_findings_not_only_stdout(profile, client, auth, monkeypatch, declare_tools):
    declare_tools('crtsh')
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {
            "status": "ok",
            "exit_code": 0,
            "stdout": json.dumps({"findings": [
                {"title": "Exposed .git/config", "severity": "high",
                 "path": "/.git/config", "kind": "exposed-file"}
            ]}),
            "stderr": "",
            "duration_ms": 1,
        }

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post(
        "/api/run_tool/crtsh",
        json={"allow_attested": True, "args": [SCOPE_HOST], "program": PROGRAM},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    payload = response.get_json()["result"]
    assert len(payload["findings"]) == 1
    only = payload["findings"][0]
    assert only["title"] == "Exposed .git/config"
    assert only["severity"] == "high"
    assert only["asset"]["program"] == PROGRAM
    assert only["target"] == SCOPE_HOST
    assert payload["stdout"]


def test_two_tools_in_one_scan_are_one_finding(client, auth, monkeypatch):
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {
            "status": "ok",
            "exit_code": 0,
            "stdout": json.dumps({"findings": [
                {"title": "Missing HSTS", "severity": "low",
                 "detail": "strict-transport-security", "kind": "missing-header"}
            ]}),
            "stderr": "",
            "duration_ms": 1,
        }

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post(
        "/api/smart_scan",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["tools_run"] >= 2
    assert len(result["findings"]) == 1
    assert len(result["findings"][0]["sources"]) >= 2


def test_a_workflow_returns_its_findings(client, auth, monkeypatch):
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST


    calls = []

    def fake_run(script_path, args=None, **kwargs):
        calls.append(list(args or []))
        body = {"findings": [{"title": "Directory listing enabled",
                              "severity": "medium", "path": "/files/"}]}
        return {"status": "ok", "exit_code": 0, "stdout": json.dumps(body),
                "stderr": "", "duration_ms": 1}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    # Step 1 is the recon chain now, not a tool run: it is handed a report that
    # says one host resolved, and step 2 scans that host.
    from conftest import patch_recon_run, recon_report

    patch_recon_run(
        monkeypatch,
        recon_report(
            target=SCOPE_HOST,
            apex="wild.test",
            hosts=["a.wild.test"],
            resolved=["a.wild.test"],
            live=["a.wild.test"],
            sentence="Cert Spotter answered: 1 host.",
        ),
    )
    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert len(result["findings"]) == 1
    assert result["findings"][0]["title"] == "Directory listing enabled"
    assert result["findings"][0]["asset"]["program"] == PROGRAM


# ------------------------------- a finding built elsewhere is adopted as it is
RECON_FINDINGS = [
    {
        "id": "f_recon_subdomains",
        "fingerprint": "subdomain:slack.com:enumeration",
        "kind": "subdomain",
        "title": "3900 subdomains resolve for slack.com",
        "severity": "info",
        "confidence": "certain",
        "target": "slack.com",
        "checked": "Enumerated names from certificate transparency and passive DNS",
        "why_it_matters": "Each name is another entry point into the program's surface",
        "remediation": "",
        "evidence": [
            {"kind": "output", "label": "source counts",
             "excerpt": "certspotter 3823, hackertarget 50, rapiddns 27, wayback 1, urlscan 0"},
            {"kind": "output", "label": "top hosts", "excerpt": "app.slack.com, api.slack.com"},
        ],
        "sources": [{"tool_id": "recon", "tool_version": "1", "reported_at": ""}],
    },
    {
        "id": "f_recon_edge",
        "fingerprint": "edge_cdn:files.slack.com:akamai",
        "kind": "edge_cdn",
        "title": "files.slack.com resolves to an edge provider",
        "severity": "info",
        "confidence": "firm",
        "target": "files.slack.com",
        "checked": "Resolved the name and read the CNAME chain",
        "evidence": [{"kind": "output", "label": "cname",
                      "excerpt": "files.slack.com -> files.slack.com.edgekey.net"}],
    },
]


def test_a_prebuilt_finding_keeps_its_fingerprint_and_kind():
    found = findings.from_tool_output(
        {"id": "recon", "version": "1"}, "slack.com",
        {"findings": RECON_FINDINGS},
        asset={"program": "slack", "type": "wildcard", "value": "*.slack.com"},
        seen_at="2026-12-18T13:00:00Z",
    )
    assert [item["fingerprint"] for item in found] == [
        "subdomain:slack.com:enumeration",
        "edge_cdn:files.slack.com:akamai",
    ]
    assert [item["kind"] for item in found] == ["subdomain", "edge_cdn"]
    assert all(item["asset"]["program"] == "slack" for item in found)
    assert found[0]["evidence"][0]["excerpt"].startswith("certspotter 3823")
    assert found[1]["sources"][0]["tool_id"] == "recon"
    assert found[1]["last_seen"] == "2026-12-18T13:00:00Z"
    assert found[0]["report"]["steps_to_reproduce"]


def test_a_volume_finding_reports_without_being_split():
    found = findings.from_tool_output(
        {"id": "recon", "version": "1"}, "slack.com", {"findings": RECON_FINDINGS[:1]})
    block = findings.report_block(found[0])
    assert "certspotter 3823" in block
    assert "### Steps to reproduce" in block
    assert "- Severity: info" in block


def test_a_prebuilt_finding_dedupes_with_a_tool_that_reports_the_same_thing():
    prebuilt = findings.from_tool_output(
        {"id": "recon", "version": "1"}, "slack.com", {"findings": RECON_FINDINGS[1:]})
    same = findings.make_finding(
        title="files.slack.com sits behind Akamai",
        target="files.slack.com",
        tool={"id": "dns_records", "version": "2"},
        severity="low",
        evidence_items=[findings.evidence("output", "dig", "files.slack.com CNAME ...")],
        kind="edge_cdn",
        detail="akamai",
    )
    merged = findings.dedupe(prebuilt + [same])
    assert len(merged) == 1
    assert {source["tool_id"] for source in merged[0]["sources"]} == {"recon", "dns_records"}
    assert merged[0]["severity"] == "low"


def test_every_finding_carries_the_copyable_report_block():
    finding = _finding()
    assert finding["report_block"].startswith("## Missing Content-Security-Policy header")
    assert "### Steps to reproduce" in finding["report_block"]
    merged = findings.dedupe([_finding(), _finding(severity="high")])[0]
    assert "### Impact" in merged["report_block"]


def test_a_route_finding_carries_its_report_block(profile, client, auth, monkeypatch, declare_tools):
    declare_tools('crtsh')
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": [
                    {"title": "Missing HSTS", "severity": "low",
                     "detail": "strict-transport-security", "kind": "missing-header"}]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/run_tool/crtsh",
                           json={"allow_attested": True, "args": [SCOPE_HOST], "program": PROGRAM}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    block = response.get_json()["result"]["findings"][0]["report_block"]
    assert block.startswith("## Missing HSTS")
    assert "- Program: %s" % PROGRAM in block


def test_the_page_renders_finding_cards_with_a_copy_button():
    """The renderer is the shared client's, and the tool page is where it is called.

    The `wfFindings` and `smartFindings` panels were on the door's console; the console is
    off the door, so what is left to hold is that the renderer exists, that the tool page
    calls it, and that the door carries neither panel.
    """
    page = open("templates/tool_detail.html", encoding="utf-8").read()
    client = open("static/js/arsenal-client.js", encoding="utf-8").read()
    door = open("templates/index.html", encoding="utf-8").read()
    assert 'id="wfFindings"' not in door and 'id="smartFindings"' not in door
    # One renderer for every surface, in the shared client.
    assert "function findingCard(" in client
    assert "function renderRun(" in client
    assert "Copy report block" in client
    assert "report_block" in client
    assert "arsenal.renderRun(" in page
    # Cards are built from text nodes, never from markup, because every string
    # in a finding came from a target or a tool.
    card_body = client.split("function findingCard(", 1)[1].split("function findingsList(", 1)[0]
    assert "innerHTML" not in card_body


# ------------------- a tool's own failure is a diagnostic, never a finding
REAL_FAILURES = [
    "S3 bucket check error: unknown",
    "crt.sh enumeration error: crt.sh gave no JSON in 3 attempts: non-JSON response",
    "Azure storage check error: HTTPSConnectionPool(host='api.blob.core.windows.net', "
    "port=443): Max retries exceeded",
    "DNS failed: [Errno -2] Name or service not known",
    "Introspection failed or returned no schema.",
]


def test_a_checks_own_failure_never_becomes_a_finding():
    for message in REAL_FAILURES:
        parsed = {"findings": [message]}
        assert findings.from_tool_output({"id": "t", "version": "1"}, "a.test", parsed) == [], message
        parsed = {"findings": [{"title": message}]}
        assert findings.from_tool_output({"id": "t", "version": "1"}, "a.test", parsed) == [], message
        parsed = {"findings": [{"name": message}]}
        assert findings.from_tool_output({"id": "t", "version": "1"}, "a.test", parsed) == [], message


def test_those_failures_land_in_the_diagnostics_instead():
    parsed = {"findings": [{"title": message} for message in REAL_FAILURES]
              + [REAL_FAILURES[0]]}
    diagnostics = findings.diagnostics_from_tool_output(parsed)
    messages = [item["message"] for item in diagnostics]
    for expected in REAL_FAILURES:
        assert expected in messages, expected
    assert len(diagnostics) == 6


def test_a_genuine_finding_still_lands_next_to_a_failure():
    parsed = {"findings": [
        {"title": "S3 bucket check error: unknown"},
        {"title": "Public S3 bucket", "severity": "high", "kind": "open-bucket",
         "detail": "bucket-name", "description": "the bucket lists its objects"},
    ]}
    found = findings.from_tool_output({"id": "cloud_assets", "version": "1"}, "a.test", parsed)
    assert [item["title"] for item in found] == ["Public S3 bucket"]
    assert found[0]["severity"] == "high"
    assert [item["message"] for item in findings.diagnostics_from_tool_output(parsed)] == [
        "S3 bucket check error: unknown"]
