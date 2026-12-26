# -*- coding: utf-8 -*-
"""The per-tool line: what each tool decided, in its own words.

The defect these hold down: a scan said "5 tools, 4 not checked" and left the
reader to open a log. Every case here is a row a person could read out loud.
"""
from engine import tool_lines


def _tool(tool_id, *, verdict, status="ok", diagnostics=None, error=None,
          findings=None, requests_sent=None, files_examined=None):
    parsed = {"status": status, "findings": findings or [],
              "diagnostics": diagnostics or []}
    if error:
        parsed["error"] = error
    if requests_sent is not None:
        parsed["requests_sent"] = requests_sent
    if files_examined is not None:
        parsed["files_examined"] = files_examined
    return {"tool_id": tool_id, "tool_version": "1", "status": status,
            "parsed": parsed,
            "verdict": {"verdict": verdict, "reason": verdict}}


def test_a_measured_zero_says_what_it_sent():
    line = tool_lines.line_for(_tool(
        "gql_assessor", verdict="no_finding_in_checked_scope",
        requests_sent=6,
        diagnostics=[{"check": "endpoint discovery",
                      "message": "none of 6 common GraphQL paths answered"}]))
    assert line["decision"] == tool_lines.EXAMINED
    assert line["evidence"] == "6 requests sent"
    assert line["findings"] == 0


def test_a_refusal_is_the_target_refusing_with_its_status():
    line = tool_lines.line_for(_tool(
        "port_scanner_v41_final", verdict="not-checked", status="error",
        error="the target refused every probe (HTTP 403)"))
    assert line["decision"] == tool_lines.REFUSED
    assert line["status"] == 403
    assert "refused" in line["reason"]


def test_a_tool_that_could_not_check_keeps_its_own_words():
    words = "no APK was supplied, so the manifest was not read"
    line = tool_lines.line_for(_tool(
        "android_manifest_audit", verdict="not-checked", status="not_checked",
        diagnostics=[{"check": "input", "message": words}]))
    assert line["decision"] == tool_lines.NOT_CHECKED
    assert line["reason"] == words


def test_a_run_that_did_not_finish_is_failed_not_not_checked():
    line = tool_lines.line_for(_tool(
        "nuclei_scan", verdict="not-checked", status="timeout",
        error="Tool did not finish within 300 seconds."))
    assert line["decision"] == tool_lines.FAILED
    assert "did not finish" in line["reason"]


def test_the_line_does_not_decide_a_verdict_of_its_own():
    # No verdict on the payload at all: the line reports that nothing is
    # supported rather than inventing a clean result from an empty finding list.
    results = [{"tool_id": "x", "status": "ok", "parsed": {"findings": []}}]
    built = tool_lines.build(results, {})
    assert built["supports"] == "the run supports nothing: no check completed"
    assert built["lines"][0]["decision"] == tool_lines.NOT_CHECKED


def test_five_tools_read_as_one_sentence():
    results = [
        _tool("asn_ip_range_mapper", verdict="found",
              findings=[{"kind": "asn_holder"}], requests_sent=2),
        _tool("crtsh", verdict="no_finding_in_checked_scope", requests_sent=1),
        _tool("port_scanner_v41_final", verdict="not-checked", status="error",
              error="the target refused the request (HTTP 403)"),
        _tool("android_manifest_audit", verdict="not-checked",
              status="not_checked",
              diagnostics=[{"check": "input", "message": "no APK was supplied"}]),
        _tool("source_tree_audit", verdict="not-checked", status="not_checked",
              diagnostics=[{"check": "input", "message": "no source tree was supplied"}]),
    ]
    built = tool_lines.build(results, {"found": 1, "no_finding_in_checked_scope": 1})
    assert built["counts"] == {"examined": 2, "refused": 1, "could_not_check": 2, "failed": 0}
    assert built["supports"] == "the run supports 1 finding"
    assert built["sentence"] == (
        "5 tools invoked: 2 examined, 1 refused by the target, 2 could not check. "
        "The run supports 1 finding.")


def test_the_scan_response_carries_one_line_per_tool(client, auth, monkeypatch):
    """Through the real route: a scan answers what each tool did, not a count."""
    import json

    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    def fake_run(script_path, args=None, **kwargs):
        return {"status": "ok", "exit_code": 0, "duration_ms": 3, "stderr": "",
                "stdout": json.dumps({"status": "completed", "findings": [],
                                      "diagnostics": [], "requests_sent": 4})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/smart_scan",
                           json={"target": SCOPE_HOST, "program": PROGRAM,
                                 "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]

    assert result["tools_run"] >= 1
    assert len(result["tool_lines"]) == result["tools_run"]
    for line in result["tool_lines"]:
        assert line["decision"] in tool_lines.DECISIONS
        assert line["reason"], "every line carries a reason, never a bare not_checked"
        assert line["evidence"] in ("4 requests sent", None)
    assert result["tool_line_sentence"].startswith("%d tool" % result["tools_run"])
    assert result["supports"].startswith("the run supports ")
