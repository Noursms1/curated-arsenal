# -*- coding: utf-8 -*-
"""A failed run says its cause, not "the tool exited with an error"."""
from __future__ import annotations

from engine import failures, findings


def test_a_missing_module_names_the_module_and_the_package():
    result = failures.diagnose(
        tool={"id": "dns_records"},
        status="error",
        exit_code=1,
        stdout="",
        stderr="Traceback (most recent call last):\n"
               '  File "dns_records.py", line 4, in <module>\n'
               "    import dns.resolver\n"
               "ModuleNotFoundError: No module named 'dns'",
    )
    assert result["category"] == "missing_dependency"
    assert "'dns'" in result["message"]
    assert "dnspython" in result["message"]
    assert "pip" not in result["message"].lower() or "install" in result["hint"].lower()
    assert result["hint"] == "Install dnspython."


def test_a_missing_module_the_caller_reported_is_used_too():
    result = failures.diagnose(tool={"id": "whois_lookup"}, status="error",
                               missing_dependency="whois")
    assert result["category"] == "missing_dependency"
    assert "python-whois" in result["message"]


def test_a_timeout_says_how_long_it_waited():
    result = failures.diagnose(tool={"id": "port_scanner_v41_final"}, status="timeout",
                               timeout_seconds=60)
    assert result["category"] == "timeout"
    assert "after 60s" in result["message"]
    assert "port_scanner_v41_final" in result["message"]


def test_a_refused_source_is_named_as_a_refusal():
    result = failures.diagnose(
        tool={"id": "crtsh"}, status="ok", exit_code=0,
        stdout="", stderr="HTTP 502 Bad Gateway from crt.sh",
    )
    assert result["category"] == "source_blocked"
    assert "refused" in result["message"]
    assert "HTTP 502" in result["message"]
    assert "not the same as finding nothing" in result["message"]


def test_a_challenge_page_is_a_refusal_too():
    result = failures.diagnose(
        tool={"id": "crtsh"}, status="ok", exit_code=0,
        stdout="<html><title>Just a moment...</title>cloudflare</html>", stderr="",
    )
    assert result["category"] == "source_blocked"


def test_a_rejected_credential_is_named_as_a_credential():
    result = failures.diagnose(
        tool={"id": "otx_lookup"}, status="error", exit_code=1,
        stdout="", stderr="OTX: auth required - set OTX_API_KEY",
    )
    assert result["category"] == "credentials"
    assert result["message"].startswith("Credentials are missing or were rejected")
    assert "OTX" in result["message"]


def test_a_non_zero_exit_leads_with_the_useful_line_not_the_traceback():
    stderr = (
        "Traceback (most recent call last):\n"
        '  File "/tmp/x.py", line 12, in <module>\n'
        "    main()\n"
        '  File "/tmp/x.py", line 9, in main\n'
        "    raise SystemExit('the target is not a domain')\n"
        "SystemExit: the target is not a domain\n"
    )
    result = failures.diagnose(tool={"id": "subenum1"}, status="error", exit_code=2,
                               stdout="", stderr=stderr)
    assert result["category"] == "non_zero_exit"
    assert "exit code 2" in result["message"]
    assert "the target is not a domain" in result["message"]
    assert "Traceback" not in result["message"]
    assert 'File "/tmp/x.py"' not in result["message"]


def test_a_silent_failure_does_not_pretend_to_know_the_cause():
    result = failures.diagnose(tool={"id": "mystery"}, status="error", exit_code=9,
                               stdout="", stderr="")
    assert result["category"] == "non_zero_exit"
    assert "with code 9" in result["message"]
    assert "printed nothing that says why" in result["message"]


def test_a_check_that_never_ran_is_not_checked():
    result = failures.diagnose(tool={"id": "dns_records"}, status="not_checked",
                               parsed={"error": "dnspython is not installed"})
    assert result["category"] == "not_checked"
    assert result["message"].startswith("Not checked:")
    assert "dnspython is not installed" in result["message"]


def test_a_clean_run_has_no_diagnosis():
    result = failures.diagnose(tool={"id": "crtsh"}, status="ok", exit_code=0,
                               stdout='{"subdomains": ["a.example.test"]}', stderr="")
    assert result["category"] == "none"
    assert result["message"] == ""


def test_no_message_is_ever_the_generic_one():
    cases = [
        dict(status="error", exit_code=1, stderr="boom"),
        dict(status="timeout"),
        dict(status="error", missing_dependency="yaml"),
        dict(status="not_checked"),
    ]
    for case in cases:
        message = failures.diagnose(tool={"id": "t"}, **case)["message"]
        assert message
        assert "exited with an error" not in message.lower(), message


def test_the_summary_line_states_the_status_and_the_count():
    found = [{"severity": "high"}, {"severity": "low"}, {"severity": "low"}]
    assert failures.summary_line(findings=found) == "3 findings: 1 high, 2 low."
    assert failures.summary_line(findings=[]) == \
        "No findings: the tool ran and reported nothing to submit."
    assert failures.summary_line(findings=[], subject="the scan") == \
        "No findings: the scan ran and reported nothing to submit."


def test_the_summary_line_leads_with_a_failure():
    diagnosis = failures.diagnose(tool={"id": "t"}, status="timeout", timeout_seconds=60)
    line = failures.summary_line(findings=[], status="timeout", diagnosis=diagnosis)
    assert line.startswith("Failed: Timed out after 60s")


def test_the_summary_line_says_nothing_was_scanned_when_nothing_was():
    line = failures.summary_line(findings=[], state="nothing_to_scan",
                                 state_message="No subdomains were found, so nothing was scanned.")
    assert line == "No subdomains were found, so nothing was scanned."


# ------------------------------------------------------- the surfaces agree
def test_a_tool_run_leads_with_the_cause(profile, client, auth, monkeypatch, declare_tools):
    declare_tools('crtsh')
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {
            "status": "error", "exit_code": 1, "stdout": "", "duration_ms": 12,
            "stderr": "Traceback (most recent call last):\n"
                      '  File "x.py", line 3, in <module>\n'
                      "    import dns.resolver\n"
                      "ModuleNotFoundError: No module named 'dns'",
        }

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/run_tool/crtsh",
                           json={"allow_attested": True, "args": [SCOPE_HOST], "program": PROGRAM}, headers=auth)
    assert response.status_code == 502, response.get_data(as_text=True)
    body = response.get_json()
    # The envelope's message is the cause, not "The tool exited with an error."
    assert body["error"]["message"].startswith("Missing dependency:")
    assert "dnspython" in body["error"]["message"]
    assert body["error"]["detail"]["category"] == "missing_dependency"
    payload = body["result"]
    assert payload["summary"].startswith("Failed: Missing dependency")
    assert "dnspython" in payload["summary"]
    assert payload["diagnosis"]["category"] == "missing_dependency"
    assert payload["stderr_lines"] == 4
    assert payload["trace"]["scan_id"]
    assert "exited with an error" not in json.dumps(payload).lower()


def test_a_timeout_says_how_long(profile, client, auth, monkeypatch, declare_tools):
    declare_tools("crtsh")
    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "timeout", "exit_code": None, "stdout": "", "stderr": "",
                "duration_ms": 60000, "message": "Tool timed out."}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/run_tool/crtsh",
                           json={"allow_attested": True, "args": [SCOPE_HOST], "program": PROGRAM}, headers=auth)
    body = response.get_json()
    assert body["error"]["detail"]["category"] == "timeout"
    payload = body["result"]
    assert payload["diagnosis"]["category"] == "timeout"
    assert payload["summary"].startswith("Failed: Timed out after")


def test_a_smart_scan_has_one_summary_and_collapsed_output(client, auth, monkeypatch):
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "duration_ms": 3, "stderr": "warning: slow",
                "stdout": json.dumps({"findings": [
                    {"title": "Missing HSTS", "severity": "low", "detail": "hsts",
                     "kind": "missing-header"}]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    # The stored engagement carries a last-known posture rather than a live policy read,
    # so a run under it is attested - the smart scan now asks the same gate every other
    # door asks, and this is the attestation that gate wants.
    response = client.post("/api/smart_scan",
                           json={"target": SCOPE_HOST, "program": PROGRAM,
                                 "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["summary"].startswith("1 finding: 1 low.")
    assert "== " in result["raw_output"]
    assert "warning: slow" in result["error_output"]
    assert result["stdout_lines"] > 0
    assert result["stderr_lines"] > 0


def test_the_workflow_carries_the_same_summary(client, auth, monkeypatch, policy_read_named_nothing):
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    calls = []
    from conftest import recon_report

    built = recon_report(target=SCOPE_HOST, apex="wild.test", hosts=["a.wild.test"],
                         resolved=["a.wild.test"], live=["a.wild.test"],
                         sentence="Cert Spotter answered: 1 host.")

    def fake_run(script_path=None, args=None, **kwargs):
        calls.append(1)
        if kwargs.get("module"):
            # The chain runs in a child now: its report is the child's last line.
            return {"status": "ok", "exit_code": 0, "stdout": json.dumps(built) + "\n",
                    "stderr": "", "duration_ms": 1}
        body = {"findings": []}
        return {"status": "ok", "exit_code": 0, "stdout": json.dumps(body),
                "stderr": "", "duration_ms": 1}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/workflow/recon",
                           json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    # Whatever the chain reports, the summary is one sentence and the raw
    # output is behind it rather than in front.
    assert result["summary"]
    assert "\n" not in result["summary"]
    assert "raw_output" in result and "error_output" in result


def test_the_result_reads_summary_then_findings_then_output():
    """The order is the point: the answer first, the evidence last."""
    client = open("static/js/arsenal-client.js", encoding="utf-8").read()
    body = client.split("function renderRun(", 1)[1]
    summary = body.index("result-summary")
    findings = body.index("findingsList(")
    raw = body.index('collapsed(data.raw_label || "Raw output"')
    errors = body.index('collapsed(label, data.error_output)')
    assert summary < findings < raw < errors
    assert 'el("details", "raw-output")' in client
    assert "open" not in client.split('el("details", "raw-output")', 1)[1][:80]


# ------------------------------------ the block is labelled by what it holds
def test_progress_lines_are_not_called_errors():
    progress = "[*] scanning a.example.test\n[*] 40 hosts queued\n[+] done in 12s"
    assert failures.error_count(progress) == 0
    assert failures.output_label(progress) == "Progress output (3 lines)"


def test_a_real_error_is_counted_and_labelled():
    mixed = ("[*] scanning\n"
             "urllib3 warning: retrying\n"
             "Traceback (most recent call last):\n"
             "ModuleNotFoundError: No module named 'dns'\n"
             "HTTP 502 Bad Gateway")
    assert failures.error_count(mixed) == 3
    assert failures.output_label(mixed) == "Error output (5 lines, 3 errors)"


def test_an_empty_block_is_labelled_with_zero_lines():
    assert failures.output_label("") == "Error output (0 lines)"


def test_a_tool_envelope_labels_its_error_block(profile, client, auth, monkeypatch, declare_tools):
    declare_tools("crtsh")
    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stdout": "{\"findings\": []}",
                "stderr": "[*] scanning " + SCOPE_HOST + "\n[*] done", "duration_ms": 2}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/run_tool/crtsh",
                           json={"allow_attested": True, "args": [SCOPE_HOST], "program": PROGRAM}, headers=auth)
    payload = response.get_json()["result"]
    assert payload["error_label"] == "Progress output (2 lines)"
    assert payload["stderr_errors"] == 0
    assert payload["stderr_lines"] == 2


def test_a_scan_with_only_diagnostics_says_the_check_did_not_complete(client, auth, monkeypatch):
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 3,
                "stdout": json.dumps({"findings": [
                    {"title": "DNS failed: [Errno -2] Name or service not known"},
                    {"title": "S3 bucket check error: unknown"},
                ]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/smart_scan",
                           json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["findings"] == []
    assert result["summary"].startswith("The check did not complete:")
    assert "not a clean result" in result["summary"]
    assert result["diagnostics"]
    assert "findings" not in result["summary"]


# ------------------------- one sentence, decided by state, on every surface
CLEAN = "No findings: the tools ran and reported nothing to submit."


def test_a_clean_run_gets_the_clean_sentence():
    assert failures.no_findings_line(findings=[], subject="the tools") == CLEAN
    assert failures.no_findings_line(findings=[], subject="the scan") == \
        "No findings: the scan ran and reported nothing to submit."


def test_a_run_with_diagnostics_never_gets_the_clean_sentence():
    line = failures.no_findings_line(
        findings=[], diagnostics=[{"message": "DNS failed"}])
    assert line == ("No findings. 1 check could not complete and is listed above, "
                    "so this is not a clean result.")
    two = failures.no_findings_line(
        findings=[], diagnostics=[{"message": "a"}, {"message": "b"}])
    assert two == ("No findings. 2 checks could not complete and are listed above, "
                   "so this is not a clean result.")
    assert CLEAN not in (line or "")


def test_a_failed_run_gets_no_clean_line_at_all():
    diagnosis = failures.diagnose(tool={"id": "t"}, status="timeout", timeout_seconds=60)
    assert failures.no_findings_line(findings=[], diagnosis=diagnosis) is None
    assert failures.no_findings_line(
        findings=[], diagnosis={"category": "missing_dependency"}) is None


def test_a_run_that_never_started_a_check_gets_no_clean_line():
    assert failures.no_findings_line(findings=[], state="nothing_to_scan") is None


def test_findings_present_means_no_sentence():
    assert failures.no_findings_line(findings=[{"severity": "high"}]) is None


def test_the_combination_he_saw_cannot_happen(client, auth, monkeypatch):
    """A completed run with diagnostics and no findings, end to end."""
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 2,
                "stdout": json.dumps({"findings": [
                    {"title": "DNS failed: [Errno -2] Name or service not known"},
                    {"title": "S3 bucket check error: unknown"},
                ]})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/smart_scan",
                           json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["findings"] == []
    assert result["diagnostics"]
    assert result["no_findings_line"] == (
        "No findings. 2 checks could not complete and are listed above, "
        "so this is not a clean result.")
    assert CLEAN not in body
    assert result["summary"].startswith("The check did not complete:")


def test_a_clean_scan_still_says_the_clean_sentence(client, auth, monkeypatch):
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": []})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/smart_scan",
                           json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    result = response.get_json()["result"]
    assert result["no_findings_line"] == "No findings: the scan ran and reported nothing to submit."


def test_no_surface_carries_a_clean_sentence_of_its_own():
    """The sentence is the server's decision; the pages must not re-bake it."""
    for path in ("templates/tool_detail.html", "static/js/arsenal-client.js"):
        text = open(path, encoding="utf-8").read()
        assert "reported nothing to submit" not in text, path
        assert "no_findings_line" in text or path.endswith("arsenal-client.js"), path


# ---------------------- a field named allow_credentials is not a failed key
CORS_STDOUT = """
{"findings": [
  {"title": "CORS allows any origin with credentials",
   "severity": "medium", "kind": "cors", "detail": "allow_credentials",
   "description": "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
   "evidence": [{"kind": "response", "label": "headers",
                 "excerpt": "access-control-allow-origin: *\\naccess-control-allow-credentials: true"}]},
  {"title": "Missing HSTS", "severity": "low", "kind": "missing-hsts",
   "detail": "strict-transport-security"}
]}
"""


def test_a_cors_finding_about_allow_credentials_is_not_a_credentials_failure():
    import json

    result = failures.diagnose(
        tool={"id": "websecscanner"}, status="ok", exit_code=0,
        stdout=CORS_STDOUT, stderr="", parsed=json.loads(CORS_STDOUT),
    )
    assert result["category"] == "none"
    assert result["message"] == ""


def test_a_cors_finding_about_a_403_route_is_not_a_blocked_source():
    import json

    parsed = {"findings": [{"title": "403 Forbidden on /admin", "severity": "low",
                            "kind": "access", "detail": "403 forbidden"}]}
    result = failures.diagnose(tool={"id": "websecscanner"}, status="ok", exit_code=0,
                               stdout=json.dumps(parsed), stderr="", parsed=parsed)
    assert result["category"] == "none"


def test_a_genuine_401_is_still_a_credentials_failure():
    result = failures.diagnose(
        tool={"id": "hackerone_api"}, status="error", exit_code=1, stdout="",
        stderr="GET /v1/hackers/programs returned 401 Unauthorized",
    )
    assert result["category"] == "credentials"
    assert result["message"].startswith("Credentials are missing or were rejected")


def test_a_missing_key_is_still_a_credentials_failure():
    result = failures.diagnose(tool={"id": "otx_lookup"}, status="error", exit_code=1,
                               stdout="", stderr="OTX: auth required - set OTX_API_KEY")
    assert result["category"] == "credentials"


def test_a_clean_run_with_findings_is_never_diagnosed_from_its_own_body():
    import json

    parsed = {"findings": [{"title": "401 on the API root", "severity": "info",
                            "kind": "auth", "detail": "401"}]}
    result = failures.diagnose(tool={"id": "websecscanner"}, status="ok", exit_code=0,
                               stdout=json.dumps(parsed), stderr="", parsed=parsed)
    assert result["category"] == "none"


# ------------------------------- a tool's own top-level diagnostics list
def test_a_top_level_diagnostics_list_is_read():
    parsed = {"diagnostics": [
        {"check": "s3", "message": "S3 bucket check error: unknown"},
        {"check": "azure", "message": "Azure storage check error: connection reset"},
        "DNS failed: [Errno -2] Name or service not known",
    ]}
    diagnostics = findings.diagnostics_from_tool_output(parsed)
    messages = [item["message"] for item in diagnostics]
    assert "S3 bucket check error: unknown" in messages
    assert "Azure storage check error: connection reset" in messages
    assert "DNS failed: [Errno -2] Name or service not known" in messages
    assert len(diagnostics) == 3
    assert findings.from_tool_output({"id": "cloud_assets", "version": "1"}, "a.test", parsed) == []


def test_a_top_level_diagnostics_list_drives_the_summary(client, auth, monkeypatch):
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 2,
                "stdout": json.dumps({
                    "diagnostics": [
                        {"check": "s3", "message": "S3 bucket check error: unknown"},
                        {"check": "dns", "message": "DNS failed: [Errno -2] Name or service not known"},
                    ],
                    "findings": [],
                })}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/smart_scan",
                           json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["findings"] == []
    assert len(result["diagnostics"]) == 2
    assert result["summary"].startswith("The check did not complete:")
    assert result["no_findings_line"].startswith("No findings. 2 checks could not complete")
