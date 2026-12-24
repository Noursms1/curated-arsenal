# -*- coding: utf-8 -*-
"""A finding is a candidate until its own request has confirmed it."""
from __future__ import annotations

import pytest

from engine import findings, validation


def _finding(title="Missing Content-Security-Policy header", severity="medium",
             kind="missing-header", detail="content-security-policy",
             request="GET / HTTP/1.1\nHost: in-scope.test", target="https://in-scope.test/",
             evidence=None):
    items = list(evidence or [])
    if request:
        items.append(findings.evidence("request", "GET /", request))
    return findings.make_finding(
        title=title, target=target, severity=severity, kind=kind, detail=detail,
        tool={"id": "http_security_header_scanner", "version": "1"},
        evidence_items=items,
    )


def _sender(reply):
    calls = []

    def send(request):
        calls.append(request)
        return reply(request) if callable(reply) else reply

    send.calls = calls
    return send


ABSENT = {"status_code": 200, "text": "HTTP/1.1 200 OK\nserver: nginx\n\nhello",
          "excerpt": "HTTP/1.1 200 OK\nserver: nginx"}
PRESENT = {"status_code": 200, "text": "content-security-policy: default-src 'self'",
           "excerpt": "HTTP/1.1 200 OK\ncontent-security-policy: default-src 'self'"}


def test_a_still_missing_header_is_validated_and_keeps_the_pair():
    send = _sender(ABSENT)
    result, summary = validation.validate_findings([_finding()], send=send, rate_seconds=0, allow_unstated=True)
    only = result[0]
    assert only["validation"]["state"] == "validated"
    assert only["submittable"] is True
    assert [item["label"] for item in only["evidence"]][-2:] == [
        "validation request", "validation response"]
    assert summary["validated"] == 1
    assert summary["requests_used"] == 1


def test_a_condition_that_is_gone_is_not_validated():
    send = _sender(PRESENT)
    result, _ = validation.validate_findings([_finding()], send=send, rate_seconds=0, allow_unstated=True)
    only = result[0]
    assert only["validation"]["state"] == "not_validated"
    assert only["submittable"] is False
    assert "**Not submittable" in only["report_block"]


def test_a_class_a_get_cannot_confirm_and_no_request_is_not_re_issued():
    """A GET is not what produced an injection finding, so it is not sent."""
    send = _sender(ABSENT)
    finding = _finding(title="Object id 1 is readable", kind="idor", detail="object 1",
                       request=None, target="https://in-scope.test/")
    result, summary = validation.validate_findings([finding], send=send, rate_seconds=0, allow_unstated=True)
    assert result[0]["validation"]["state"] == "could_not_validate"
    assert result[0]["validation"]["reason"] == validation.NO_REQUEST
    assert send.calls == []
    assert summary["could_not_validate"] == 1


def test_a_missing_header_with_no_recorded_request_is_re_issued_as_a_get_of_the_target():
    """The tool records no request, but the target it read is the request."""
    send = _sender(ABSENT)
    result, summary = validation.validate_findings(
        [_finding(request=None)], send=send, rate_seconds=0, allow_unstated=True)
    assert send.calls[0]["method"] == "GET"
    assert send.calls[0]["url"] == "https://in-scope.test/"
    assert result[0]["validation"]["state"] == "validated"
    assert summary["validated"] == 1


def test_a_header_that_is_now_present_is_not_validated():
    """Reading for the sentence about its absence would call a fixed issue live."""
    send = _sender(PRESENT)
    result, _ = validation.validate_findings([_finding(request=None)], send=send, rate_seconds=0, allow_unstated=True)
    assert result[0]["validation"]["state"] == "not_validated"
    assert "content-security-policy" in result[0]["validation"]["detail"].lower()


def test_a_forbidden_program_means_no_requests_at_all():
    send = _sender(ABSENT)
    forbidden = "Do not use automated tools or scanners. Reports produced that way will be closed."
    result, summary = validation.validate_findings(
        [_finding(), _finding(title="Missing HSTS", kind="missing-hsts", detail="hsts")],
        policy=forbidden, send=send, rate_seconds=0, allow_unstated=True)
    assert send.calls == []
    assert all(item["validation"]["reason"] == validation.PROGRAM_PROHIBITS for item in result)
    assert all(item["submittable"] is False for item in result)
    assert summary["program_prohibits"] is True
    assert "forbids automated requests" in validation.summary_line(summary)


def test_a_refused_target_is_could_not_validate_with_the_reason():
    send = _sender({"refused": True, "reason": "ConnectionError: name resolution failed"})
    result, _ = validation.validate_findings([_finding()], send=send, rate_seconds=0, allow_unstated=True)
    assert result[0]["validation"]["reason"] == validation.TARGET_REFUSED
    assert "name resolution" in result[0]["validation"]["detail"]


def test_a_blind_class_is_never_re_issued():
    send = _sender(ABSENT)
    result, _ = validation.validate_findings(
        [_finding(title="Blind SSRF in the importer", kind="blind_ssrf", detail="importer")],
        send=send, rate_seconds=0, allow_unstated=True)
    assert result[0]["validation"]["reason"] == validation.CLASS_NOT_CONFIRMABLE
    assert send.calls == []


def test_a_recorded_fact_is_not_re_issued():
    send = _sender(ABSENT)
    result, _ = validation.validate_findings(
        [_finding(title="120 hosts under example.test", kind="subdomain", detail="120 hosts")],
        send=send, rate_seconds=0, allow_unstated=True)
    assert result[0]["validation"]["reason"] == validation.CLASS_NOT_CONFIRMABLE
    assert send.calls == []


def test_the_cap_stops_the_requests():
    send = _sender(ABSENT)
    items = [_finding(detail="csp-%d" % index, kind="missing-header") for index in range(4)]
    result, summary = validation.validate_findings(
        items, send=send, rate_seconds=0, max_requests=2, allow_unstated=True)
    assert summary["requests_used"] == 2
    assert len(send.calls) == 2
    reasons = [item["validation"].get("reason") for item in result]
    assert reasons.count(validation.CAP_REACHED) == 2


def test_the_rate_is_waited_between_requests():
    waited = []
    send = _sender(ABSENT)
    items = [_finding(detail="csp-%d" % index) for index in range(3)]
    validation.validate_findings(items, send=send, rate_seconds=1.0,
                               sleep=waited.append, allow_unstated=True)
    assert waited == [1.0, 1.0]


def test_only_the_recorded_request_is_ever_sent():
    send = _sender(ABSENT)
    validation.validate_findings([_finding()], send=send, rate_seconds=0, allow_unstated=True)
    sent = send.calls[0]
    assert sent["method"] == "GET"
    assert sent["url"] == "https://in-scope.test/"
    assert sent["recorded"] == "GET / HTTP/1.1\nHost: in-scope.test"
    assert len(send.calls) == 1


def test_the_report_block_says_the_state():
    result, _ = validation.validate_findings([_finding()], send=_sender(ABSENT), rate_seconds=0, allow_unstated=True)
    block = result[0]["report_block"]
    assert "- Validation: validated" in block
    assert "**Not submittable" not in block


def test_the_summary_line_counts_the_states():
    line = validation.summary_line({"total": 3, "validated": 1, "not_validated": 1,
                                    "could_not_validate": 1})
    assert line == "3 findings, 1 validated, 1 not validated, 1 could not be validated."


def test_a_present_marker_that_is_still_present_is_validated():
    finding = _finding(title="Server version disclosed", kind="technology_version_finding",
                       detail="nginx/1.18.0",
                       evidence=[findings.evidence("output", "header", "server: nginx/1.18.0")])
    send = _sender({"status_code": 200, "text": "server: nginx/1.18.0",
                    "excerpt": "server: nginx/1.18.0"})
    result, _ = validation.validate_findings([finding], send=send, rate_seconds=0, allow_unstated=True)
    assert result[0]["validation"]["state"] == "validated"


# ------------------------------------------------------------------- routes
def test_the_route_validates_a_list_and_needs_the_key(client, auth, monkeypatch):
    assert client.post("/api/validate/findings", json={"findings": []}).status_code in (401, 403)

    from engine import validation as module

    monkeypatch.setattr(module, "_default_send", lambda request: ABSENT)
    body = {"findings": [_finding()], "rate_seconds": 0, "allow_attested": True}
    response = client.post("/api/validate/findings", json=body, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["findings"][0]["validation"]["state"] == "validated"
    assert result["validation"]["summary"].startswith("1 finding, 1 validated")


def test_the_route_validates_a_kept_run(client, auth, monkeypatch):
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": [
                    {"title": "Missing Content-Security-Policy header", "severity": "medium",
                     "kind": "missing-header", "detail": "content-security-policy",
                     "evidence": [{"kind": "request", "label": "GET /",
                                   "excerpt": "GET / HTTP/1.1\\nHost: %s" % SCOPE_HOST}]}]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    client.post("/api/smart_scan", json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    detail = client.get("/api/history/target",
                        query_string={"program": PROGRAM, "target": SCOPE_HOST},
                        headers=auth).get_json()["result"]
    run_id = detail["run"]["run_id"]

    from engine import validation as module

    monkeypatch.setattr(module, "_default_send", lambda request: ABSENT)
    response = client.post("/api/validate/run/%s" % run_id,
                           json={"rate_seconds": 0, "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["findings"][0]["validation"]["state"] == "validated"

    kept = client.get("/api/history/run/%s" % run_id, headers=auth).get_json()["result"]["run"]
    assert kept["findings"][0]["validation"]["state"] == "validated"
    assert kept["validation"]["validated"] == 1


def test_validating_an_unknown_run_is_404(client, auth):
    response = client.post("/api/validate/run/r_missing", json={}, headers=auth)
    assert response.status_code == 404


# ------------------------------------------------------------ policy source
PERMISSIVE = "Automated scanning is welcome. Run whatever you like."


def _blocking_sender(monkeypatch):
    from engine import validation as module

    monkeypatch.setattr(module, "_default_send", lambda request: ABSENT)


def test_a_stored_run_policy_beats_a_permissive_body_copy(client, auth, monkeypatch):
    """The record must not show a check that ran against text from this call."""
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": []})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    client.post("/api/smart_scan", json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    detail = client.get("/api/history/target",
                        query_string={"program": PROGRAM, "target": SCOPE_HOST},
                        headers=auth).get_json()["result"]
    run_id = detail["run"]["run_id"]

    # The kept run stands on a policy that forbids automated requests.
    from engine import history as history_module

    book = history_module.History()
    run = book.run(run_id)
    book.replace(dict(run, policy="No automated scanning. Do not use automated tools."))

    _blocking_sender(monkeypatch)
    response = client.post("/api/validate/run/%s" % run_id,
                           json={"rate_seconds": 0, "policy": PERMISSIVE, "allow_attested": True},
                           headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    summary = response.get_json()["result"]["validation"]
    assert summary["policy_source"] == "run"
    assert "differs from the run copy" in summary["policy_note"]
    assert summary["program_prohibits"] is True


def test_a_run_without_a_policy_uses_the_requests_copy_and_says_so(client, auth, monkeypatch):
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": [
                    {"title": "Missing Content-Security-Policy header", "severity": "medium",
                     "kind": "missing-header", "detail": "content-security-policy",
                     "evidence": [{"kind": "request", "label": "GET /",
                                   "excerpt": "GET / HTTP/1.1\\nHost: %s" % SCOPE_HOST}]}]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    client.post("/api/smart_scan", json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    detail = client.get("/api/history/target",
                        query_string={"program": PROGRAM, "target": SCOPE_HOST},
                        headers=auth).get_json()["result"]
    run_id = detail["run"]["run_id"]

    _blocking_sender(monkeypatch)
    response = client.post("/api/validate/run/%s" % run_id,
                           json={"rate_seconds": 0, "policy": PERMISSIVE, "allow_attested": True},
                           headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    summary = response.get_json()["result"]["validation"]
    assert summary["policy_source"] == "request"
    assert "rested on the text in this request" in summary["policy_note"]


def test_the_policy_text_is_read_from_a_run_or_from_an_engagement():
    from app import _policy_from_engagement, _policy_from_run

    assert _policy_from_run({"policy": "stored"})["text"] == "stored"
    assert _policy_from_run({"scope": {"policy_text": "in the scope"}})["text"] == "in the scope"
    assert _policy_from_run({"scope": {"asset": {}}}) is None
    assert _policy_from_engagement(None) is None
    assert _policy_from_engagement("a-program-that-is-not-stored") is None


def test_a_run_keeps_the_policy_it_stood_on_and_its_validation_uses_it(
        client, auth, monkeypatch):
    """The policy the run was authorised against is on the run, read once."""
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST
    from engine import history as history_module

    blocking = "No automated scanning. Do not use automated tools."
    monkeypatch.setattr("app._scope_policy", lambda lookup, program: blocking)

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": [
                    {"title": "Missing Content-Security-Policy header", "severity": "medium",
                     "kind": "missing-header", "detail": "content-security-policy",
                     "evidence": [{"kind": "request", "label": "GET /",
                                   "excerpt": "GET / HTTP/1.1\nHost: %s" % SCOPE_HOST}]}]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    client.post("/api/smart_scan", json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    detail = client.get("/api/history/target",
                        query_string={"program": PROGRAM, "target": SCOPE_HOST},
                        headers=auth).get_json()["result"]
    run = detail["run"]
    assert run["policy"]["source"] == "hackerone"
    assert run["policy"]["read_at"]
    assert "text" not in run["policy"]

    book = history_module.History()
    kept = book.policy_for(run)
    assert kept["text"] == blocking

    # A second run on the same policy keeps one copy of the text, not two.
    client.post("/api/smart_scan", json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    assert book.storage()["policies_kept"] == 1

    # ...and it does not move the first run's date. The stored copy is shared and
    # is rewritten with the newest read, so a reader that preferred the stored
    # date answered "when was this text last read" instead of "when did this run
    # read it". That made the assertion below pass or fail on whether the two runs
    # landed in different seconds, which is a flake with a product defect under it.
    assert book.policy_for(run)["read_at"] == run["policy"]["read_at"]

    # Validating the run now rests on the run's own policy: no body policy
    # needed, and no request sent, because the policy forbids it.
    _blocking_sender(monkeypatch)
    response = client.post("/api/validate/run/%s" % run["run_id"],
                           json={"rate_seconds": 0, "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    summary = response.get_json()["result"]["validation"]
    assert summary["policy_source"] == "run"
    assert summary["policy_read_at"] == run["policy"]["read_at"]
    assert summary["program_prohibits"] is True
    assert summary["requests_used"] == 0


# ------------------------------------------------------------------- the UI
def test_the_card_says_the_state_and_the_page_can_start_the_step():
    """A guard: the badge, the evidence marking and the button stay wired."""
    from pathlib import Path

    client = Path(__file__).resolve().parents[1] / "static" / "js" / "arsenal-client.js"
    script = client.read_text(encoding="utf-8")
    assert 'finding-state " + (STATE_CLASSES[state] || "is-unchecked")' in script
    assert '"Validated"' in script and '"Not validated"' in script
    assert '"Could not be validated"' in script
    assert '"/api/validate/findings"' in script
    assert "Not submittable: this finding was not validated." in script
    assert "validationBar(data.findings, data.target" in script
    assert "is-validation" in script

    # The button and the target it needs lived on the door's console. The console is off the
    # door, so what holds is the client's wiring and the door carrying none of it.
    door = (Path(__file__).resolve().parents[1] / "templates" / "index.html").read_text(
        encoding="utf-8")
    assert "validationBar(" not in door
    assert "target: data.target || target," not in door


def test_the_card_does_not_read_certainty_as_an_unvalidated_claim():
    """Confidence is about the observation. The validation state answers a
    different question, so it gets its own line instead of sitting next to the
    confidence where "certain" and "not validated" read as one contradiction."""
    from pathlib import Path

    script = (Path(__file__).resolve().parents[1] / "static" / "js" /
              "arsenal-client.js").read_text(encoding="utf-8")
    assert 'finding.confidence + " observation"' in script
    assert 'finding.confidence + " confidence"' not in script
    # The badge is still built, and it is no longer pushed into the meta line.
    assert 'bits.push(stateBadge(finding))' not in script
    assert "stateLine.appendChild(stateBadge(finding))" in script
    assert "finding-submittable" in script


def test_the_pipeline_plan_has_its_own_render():
    """The plan is meant to be read before anything runs: the limits, the gate
    and the checks are on the page, not only in the JSON."""
    from pathlib import Path

    script = (Path(__file__).resolve().parents[1] / "static" / "js" /
              "arsenal-client.js").read_text(encoding="utf-8")
    assert "function pipelineBlock(plan)" in script
    assert "per host per minute" in script
    assert "Program rules: " in script
    assert "data.pipeline && (data.pipeline.checks || data.pipeline.state)" in script


def test_the_run_shows_the_callback_host_and_its_status():
    """An unproven callback is not a weakness, and a proven one is the only
    thing that proves blind injection: the page has to show which is which."""
    from pathlib import Path

    script = (Path(__file__).resolve().parents[1] / "static" / "js" /
              "arsenal-client.js").read_text(encoding="utf-8")
    assert "function callbacksBlock(callbacks)" in script
    assert "came back" in script
    assert "data.pipeline && data.pipeline.callbacks" in script


def test_the_context_section_has_its_own_render():
    """Context facts keep their substance and their own section, so the findings
    count stops counting them."""
    from pathlib import Path

    script = (Path(__file__).resolve().parents[1] / "static" / "js" /
              "arsenal-client.js").read_text(encoding="utf-8")
    assert "function contextBlock(items)" in script
    assert "data.context && data.context.length" in script
    assert "run-context" in script
    assert "that are not findings" in script


def test_the_scan_hands_back_its_run_id_and_the_states_stick(client, auth, monkeypatch):
    """The page needs the id, or what it validates is lost when the page moves on."""
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": [
                    {"title": "Missing Content-Security-Policy header", "severity": "medium",
                     "kind": "missing-header", "detail": "content-security-policy",
                     "evidence": [{"kind": "request", "label": "GET /",
                                   "excerpt": "GET / HTTP/1.1\\nHost: %s" % SCOPE_HOST}]}]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    scan = client.post("/api/smart_scan",
                       json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    assert scan.status_code == 200, scan.get_data(as_text=True)
    run_id = scan.get_json()["result"]["run_id"]
    assert run_id and run_id.startswith("r_")

    _blocking_sender(monkeypatch)
    response = client.post("/api/validate/run/%s" % run_id,
                           json={"rate_seconds": 0, "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    assert response.get_json()["result"]["run_id"] == run_id

    kept = client.get("/api/history/run/%s" % run_id,
                      headers=auth).get_json()["result"]["run"]
    assert kept["findings"][0]["validation"]["state"] == "validated"
    assert kept["validation"]["validated"] == 1


def test_the_button_posts_to_the_run_when_it_has_one():
    from pathlib import Path

    script = (Path(__file__).resolve().parents[1] / "static" / "js"
              / "arsenal-client.js").read_text(encoding="utf-8")
    assert '"/api/validate/run/" + encodeURIComponent(runId)' in script
    assert ': "/api/validate/findings";' in script
    assert "data.run_id || \"\"" in script

    door = (Path(__file__).resolve().parents[1] / "templates" / "index.html").read_text(
        encoding="utf-8")
    assert "run_id: data.run_id || \"\"," not in door


# ------------------------------------------- the shape the catalogue writes
def _tool_finding(parsed, target="https://in-scope.test/search?q=1"):
    found = findings.from_tool_output({"id": "xss_reflected", "version": "1.1"}, target, parsed)
    assert len(found) == 1
    return found[0]


REFLECTED = {
    "tool": "ReflectedXSSScanner",
    "version": "1.1",
    "target": "https://in-scope.test/search?q=1",
    "status": "completed",
    "findings": [{
        "title": "Reflected XSS in parameter 'q'",
        "severity": "high",
        "confidence": "firm",
        "kind": "reflected_xss",
        "detail": "parameter q",
        "checked": "sent 4 payload(s) in parameter q and looked for each unencoded",
        "evidence": [
            {"kind": "request", "label": "GET https://in-scope.test/search?q=%3Cscript%3E",
             "excerpt": "parameter q = <script>alert(1)</script>"},
            {"kind": "response", "label": "body", "excerpt": "<html><script>alert(1)</script>"},
        ],
    }],
}


def test_a_request_recorded_as_a_label_is_the_request_that_is_re_issued():
    """The catalogue's tools record "GET <url>", not an HTTP dump."""
    finding = _tool_finding(REFLECTED)
    request = validation.extract_request(finding)
    assert request["method"] == "GET"
    assert request["url"] == "https://in-scope.test/search?q=%3Cscript%3E"
    assert request["recorded"] == "GET https://in-scope.test/search?q=%3Cscript%3E"


def test_a_reflected_payload_is_what_confirms_the_finding():
    """The parameter name is not a string a response carries; the payload is."""
    finding = _tool_finding(REFLECTED)
    send = _sender({"status_code": 200, "text": "<html><script>alert(1)</script>",
                    "excerpt": "HTTP/1.1 200 OK"})
    result, summary = validation.validate_findings([finding], send=send, rate_seconds=0, allow_unstated=True)
    only = result[0]
    assert only["validation"]["state"] == "validated", only["validation"]
    assert only["submittable"] is True
    assert "<script>alert(1)</script>" in only["validation"]["detail"]
    assert summary["validated"] == 1


def test_a_payload_that_no_longer_comes_back_is_not_validated():
    finding = _tool_finding(REFLECTED)
    send = _sender({"status_code": 200, "text": "<html>&lt;script&gt;alert(1)&lt;/script&gt;",
                    "excerpt": "HTTP/1.1 200 OK"})
    result, _ = validation.validate_findings([finding], send=send, rate_seconds=0, allow_unstated=True)
    assert result[0]["validation"]["state"] == "not_validated"
    assert "no longer carries" in result[0]["validation"]["detail"]


def test_the_program_headers_go_out_with_the_re_issue():
    """A program that requires a header gets it, or its refusal is misread."""
    finding = _tool_finding(REFLECTED)
    send = _sender({"status_code": 200, "text": "<script>alert(1)</script>",
                    "excerpt": "HTTP/1.1 200 OK"})
    result, summary = validation.validate_findings(
        [finding], send=send, rate_seconds=0, allow_unstated=True,
        headers={"User-Agent": "arsenal/1.0 researcher@example.test"})
    assert send.calls[0]["headers"]["User-Agent"] == "arsenal/1.0 researcher@example.test"
    assert summary["headers_sent"] == ["User-Agent"]
    assert result[0]["validation"]["state"] == "validated"


def test_a_validated_finding_keeps_the_bytes_that_proved_it():
    """A status and a sentence are a claim; the pair is what a triager re-reads."""
    finding = _tool_finding(REFLECTED)
    send = _sender({"status_code": 200, "text": "<html><script>alert(1)</script>",
                    "excerpt": "HTTP/1.1 200 OK\nServer: nginx\n\n<html><script>alert(1)</script>"})
    result, _ = validation.validate_findings([finding], send=send, rate_seconds=0, allow_unstated=True)
    proof = result[0]["proof"]
    assert proof["request_method"] == "GET"
    assert proof["request_url"].startswith("https://in-scope.test/search?q=")
    assert proof["request_bytes"].startswith("GET https://in-scope.test/search?q=")
    assert "Server: nginx" in proof["response_bytes"]
    assert proof["status_code"] == 200


def test_a_re_issue_that_answers_differently_is_not_the_same_exchange():
    """The condition is met under different terms if the status class changed."""
    finding = _finding(evidence=[findings.evidence(
        "response", "the first observation", "HTTP/1.1 200 OK\nserver: nginx\n\nhello")])
    send = _sender({"status_code": 404, "text": "not found",
                    "excerpt": "HTTP/1.1 404 Not Found\n\nnot found"})
    result, _ = validation.validate_findings([finding], send=send, rate_seconds=0, allow_unstated=True)
    assert result[0]["validation"]["state"] == "not_validated"
    assert "not the same exchange" in result[0]["validation"]["detail"]
    assert result[0]["submittable"] is False
