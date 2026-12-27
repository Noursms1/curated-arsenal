# -*- coding: utf-8 -*-
"""A workflow that scanned nothing must not report a clean result.

Step 1 used to be one enumeration tool, and when it found no subdomain step 2
reported "status": "complete" with an empty list: work that never ran rendered
as success. Step 1 is now the recon chain, which says which of its sources
answered, which had nothing, which refused and which were never reached, and
the nothing_to_scan state survives the swap.
"""
from __future__ import annotations

import json
import os

import pytest

from conftest import PROGRAM, SCOPE_HOST, patch_recon_run, recon_outcomes, recon_report


@pytest.fixture(autouse=True)
def _identification_answer(policy_read_named_nothing):
    """Every run in this file starts; the gate has its own tests elsewhere."""
    return policy_read_named_nothing


def _nothing_found(monkeypatch, **kwargs):
    built = recon_report(target=SCOPE_HOST, apex=SCOPE_HOST, **kwargs)
    return patch_recon_run(monkeypatch, built)


def test_a_workflow_that_found_no_subdomains_is_not_a_success(client, auth, monkeypatch):
    from app import runner

    calls = []
    monkeypatch.setattr(
        runner,
        "run_tool",
        lambda script_path, args=None, **kw: calls.append(list(args or [])) or {"status": "ok"},
    )
    recon_calls = _nothing_found(
        monkeypatch,
        sentence="crt.sh could not be reached; Cert Spotter answered and had nothing.",
    )

    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]

    assert result["state"] == "nothing_to_scan"
    assert "nothing was scanned" in result["message"]
    assert SCOPE_HOST in result["message"]
    # The sentence the chain produced survives into the message, so the reason
    # is the chain's, not a generic one.
    assert "Cert Spotter answered and had nothing" in result["message"]
    assert result["step2_scans"] == []
    # The chain ran, and no tool was handed an empty host list.
    assert recon_calls["count"] == 1
    assert calls == [], calls


def test_the_workflow_carries_which_sources_answered(client, auth, monkeypatch):
    sources = recon_outcomes(
        ("crt", "crt.sh", "blocked", "HTTP 502 from the provider", 0),
        ("certspotter", "Cert Spotter", "empty", "answered, no host under in-scope.test", 0),
        ("hackertarget", "HackerTarget", "could_not_ask", "timed out after 12s", 0),
    )
    _nothing_found(monkeypatch, sources=sources, sentence="crt.sh refused to answer.")

    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["state"] == "nothing_to_scan"
    step1 = result["step1_subdomains"]
    by_id = {item["id"]: item for item in step1["sources"]}
    assert by_id["crt"]["state"] == "blocked"
    assert "502" in by_id["crt"]["detail"]
    assert by_id["certspotter"]["state"] == "empty"
    assert by_id["hackertarget"]["state"] == "could_not_ask"
    # The whole report travels with the result, so nothing is lost in the swap.
    assert result["report"]["sources"] == sources


def test_a_workflow_that_found_subdomains_still_scans(client, auth, monkeypatch):
    from app import runner

    calls = []

    def fake_run(script_path, args=None, **kwargs):
        calls.append(list(args or []))
        return {
            "status": "ok",
            "exit_code": 0,
            "stdout": json.dumps({"findings": []}),
            "stderr": "",
            "duration_ms": 1,
        }

    monkeypatch.setattr(runner, "run_tool", fake_run)
    built = recon_report(
        target=SCOPE_HOST,
        apex="wild.test",
        hosts=["a.wild.test"],
        resolved=["a.wild.test"],
        live=["a.wild.test"],
        sentence="Cert Spotter answered: 1 host.",
    )
    patch_recon_run(monkeypatch, built)

    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert "state" not in result
    assert calls == [["a.wild.test"]], calls
    assert len(result["step2_scans"]) == 1
    assert result["step2_scans"][0]["tool_id"]
    assert result["report"]["steps"]["subdomains"]["count"] == 1


def test_only_the_hosts_that_resolved_are_scanned(client, auth, monkeypatch):
    from app import runner

    calls = []
    monkeypatch.setattr(
        runner,
        "run_tool",
        lambda script_path, args=None, **kw: calls.append(list(args or []))
        or {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1},
    )
    built = recon_report(
        target=SCOPE_HOST,
        apex="wild.test",
        hosts=["dead.wild.test", "a.wild.test"],
        resolved=["dead.wild.test", "a.wild.test"],
        live=["a.wild.test"],
        sentence="one of two resolved",
    )
    patch_recon_run(monkeypatch, built)

    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    result = response.get_json()["result"]
    assert calls == [["a.wild.test"]], calls
    assert len(result["step2_scans"]) == 1


def test_a_host_outside_the_scope_is_not_scanned(client, auth, monkeypatch):
    from app import runner

    calls = []
    monkeypatch.setattr(
        runner,
        "run_tool",
        lambda script_path, args=None, **kw: calls.append(list(args or []))
        or {"status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1},
    )
    built = recon_report(
        target=SCOPE_HOST,
        apex="wild.test",
        hosts=["a.wild.test", "blocked.wild.test"],
        resolved=["a.wild.test", "blocked.wild.test"],
        live=["a.wild.test", "blocked.wild.test"],
        sentence="two hosts",
    )
    patch_recon_run(monkeypatch, built)

    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    result = response.get_json()["result"]
    assert calls == [["a.wild.test"]], calls
    skipped = result.get("step2_skipped_out_of_scope") or []
    assert [item["target"] for item in skipped] == ["blocked.wild.test"]
    assert skipped[0]["reason"]


def test_the_page_shows_the_run_summary_the_server_built(client, auth, monkeypatch):
    """The state sentence reaches the reader through the summary line."""
    from app import runner
    from conftest import PROGRAM, SCOPE_HOST

    from conftest import recon_report

    built = recon_report(target=SCOPE_HOST, hosts=[], resolved=[], live=[],
                         sentence="No source answered.")

    def fake_run(script_path=None, args=None, **kwargs):
        if kwargs.get("module"):
            # The chain is a child now: its report is the last line of stdout.
            return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                    "stdout": json.dumps(built) + "\n"}
        return {"status": "ok", "exit_code": 0, "stderr": "", "duration_ms": 1,
                "stdout": json.dumps({"findings": []})}

    monkeypatch.setattr(runner, "run_tool", fake_run)
    response = client.post("/api/workflow/recon",
                           json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True}, headers=auth)
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["summary"] == result["message"]
    assert "nothing was scanned" in result["summary"]
    # The workflow panel is off the public home page (the door is the proof pack), so the
    # rendering assertion that used to live here has nothing to read. The route's answer is
    # what this test is about, and it is asserted above.
    assert "Auto Recon Workflow" not in open(os.path.join("templates", "index.html"),
                                             encoding="utf-8").read()


def test_the_chain_findings_survive_the_merge(client, auth, monkeypatch):
    """The route runs the chain's findings through the findings model's dedupe
    and sort. A finding built by the chain must come out the other side."""
    from app import runner

    monkeypatch.setattr(
        runner,
        "run_tool",
        lambda *a, **k: {
            "status": "ok",
            "exit_code": 0,
            "stdout": "{}",
            "stderr": "",
            "duration_ms": 1,
        },
    )
    chain_finding = {
        "id": "f_0123456789ab",
        "fingerprint": "subdomain:a.wild.test:one host",
        "title": "One host discovered",
        "severity": "info",
        "confidence": "certain",
        "target": "a.wild.test",
        "asset": {"program": PROGRAM, "type": "exact", "value": "a.wild.test"},
        "tool": {"id": "recon", "version": "1.0.0"},
        "sources": [{"tool_id": "certspotter", "tool_version": "1", "reported_at": ""}],
        "checked": "certificate transparency was queried",
        "why_it_matters": "a host is surface",
        "remediation": "",
        "evidence": [{"kind": "output", "label": "hosts", "excerpt": "a.wild.test"}],
        "report": {
            "title": "One host discovered",
            "summary": "one host",
            "steps_to_reproduce": "certificate transparency was queried",
            "impact": "more surface",
            "remediation": "",
        },
        "first_seen": "",
        "last_seen": "",
    }
    patch_recon_run(
        monkeypatch,
        recon_report(
            target=SCOPE_HOST,
            apex="wild.test",
            hosts=["a.wild.test"],
            resolved=["a.wild.test"],
            live=["a.wild.test"],
            sentence="one host",
            findings=[chain_finding],
        ),
    )

    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    found = response.get_json()["result"]["findings"]
    assert [item["id"] for item in found] == ["f_0123456789ab"]
    assert found[0]["fingerprint"] == chain_finding["fingerprint"]


def test_the_workflow_keeps_a_run_in_the_history(client, auth, monkeypatch):
    """Smart scans and single tool runs are in the history. A workflow run has
    to be there too, with the chain and the scans it actually used."""
    from app import runner

    monkeypatch.setattr(
        runner,
        "run_tool",
        lambda *a, **k: {
            "status": "ok",
            "exit_code": 0,
            "stdout": "{}",
            "stderr": "",
            "duration_ms": 1,
        },
    )
    patch_recon_run(
        monkeypatch,
        recon_report(
            target=SCOPE_HOST,
            apex="wild.test",
            hosts=["a.wild.test"],
            resolved=["a.wild.test"],
            live=["a.wild.test"],
            sentence="one host",
        ),
    )

    run = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert run.status_code == 200, run.get_data(as_text=True)

    response = client.get(
        "/api/history/target",
        query_string={"target": SCOPE_HOST, "program": PROGRAM},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    recorded = response.get_json()["result"]["run"]
    assert recorded["route"] == "workflow"
    assert recorded["status"] == "ok"
    tools = recorded["tools"]
    assert tools[0]["id"] == "recon"
    assert tools[0]["status"] == "ok"
    assert len(tools) == 2


def test_a_workflow_that_scanned_nothing_is_recorded_as_not_checked(client, auth, monkeypatch):
    """The history must not turn "nothing was scanned" into a clean run.

    The step here is blocked rather than empty: no provider answered, so the
    chain entry is not_checked too. An empty step would record the chain as ok
    (it asked and there was nothing) with the run still not_checked, which is
    the distinction the states exist for.
    """
    _nothing_found(
        monkeypatch,
        state="blocked",
        sources=recon_outcomes(("crt", "crt.sh", "blocked", "HTTP 502", 0)),
        sentence="crt.sh refused to answer. Nothing was checked.",
    )

    run = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert run.status_code == 200, run.get_data(as_text=True)

    response = client.get(
        "/api/history/target",
        query_string={"target": SCOPE_HOST, "program": PROGRAM},
        headers=auth,
    )
    recorded = response.get_json()["result"]["run"]
    assert recorded["route"] == "workflow"
    assert recorded["status"] == "not_checked"
    assert recorded["tools"][0]["id"] == "recon"
    assert recorded["tools"][0]["status"] == "not_checked"


# ------------------------------------------- the policy the run was read under
def test_the_workflow_keeps_the_policy_it_ran_against(client, auth, monkeypatch):
    """Validation re-issues a finding's own request and checks the prohibition
    first. It reads that policy from the run record before anywhere else, so the
    run has to carry the text the gate itself read."""
    from types import SimpleNamespace

    import app as app_module
    from engine import history as history_module

    policy_text = "DO NOT use automated tools or scanners."
    scope = SimpleNamespace(program=PROGRAM, policy=policy_text, instructions=[],
                            other_assets={}, fetched_at="2026-12-18T09:58:00Z")
    monkeypatch.setattr(app_module, "_program_scope", lambda lookup, handle: scope)
    monkeypatch.setattr(app_module, "_policy_from_engagement", lambda program: None)
    monkeypatch.setattr(app_module, "_scope_policy", lambda lookup, handle: policy_text)
    _nothing_found(monkeypatch, sentence="crt.sh refused to answer.")

    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)

    listed = client.get(
        "/api/history/target?target=%s&program=%s" % (SCOPE_HOST, PROGRAM), headers=auth
    ).get_json()["result"]
    run = listed["run"]
    assert run and run.get("target") == SCOPE_HOST, listed
    ref = run["policy"]
    assert ref["sha256"] and ref["read_at"]
    assert ref["source"] == "hackerone"
    kept = app_module.history_book().policy_for(run)
    assert kept["text"] == policy_text


def test_the_workflow_hands_back_the_run_id_it_kept(client, auth, monkeypatch):
    """The page validates by run id. Without one it falls back to a route that
    persists nothing, and the states a reader just saw are lost."""
    _nothing_found(monkeypatch, sentence="crt.sh refused to answer.")

    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "allow_attested": True},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert isinstance(result["run_id"], str) and result["run_id"].startswith("r_")

    listed = client.get(
        "/api/history/target?target=%s&program=%s" % (SCOPE_HOST, PROGRAM), headers=auth
    ).get_json()["result"]
    assert listed["run"]["run_id"] == result["run_id"]


# ------------------------------------------------- the test-account session
SESSION_KEY = __import__("base64").urlsafe_b64encode(b"k" * 32).decode("ascii")


def _save_session(monkeypatch, **over):
    from engine import sessions

    monkeypatch.setenv("ARSENAL_SESSION_KEY", SESSION_KEY)
    payload = {
        "label": "acme test account",
        "program": PROGRAM,
        "host": SCOPE_HOST,
        "cookies": {"session": "ZZTOPSECRET-cookie"},
        "headers": {"X-Test-Account": "acme"},
        "account_owned": True,
        "verified": {"authenticated": True, "url": "https://in-scope.test/account",
                     "status": 200},
    }
    payload.update(over)
    # Stored as the caller that will use it: a session with no owner is refused by
    # any caller now, which is the property the ownership fix brought with it.
    sessions.SessionStore().save(payload, owner={"id": "key:test-caller",
                                                 "label": "test-caller"})


def test_the_workflow_refuses_a_session_for_another_program(client, auth, monkeypatch):
    _save_session(monkeypatch, program="another-program")
    _nothing_found(monkeypatch, sentence="crt.sh refused to answer.")

    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "session": "acme test account"},
        headers=auth,
    )
    assert response.status_code == 403, response.get_data(as_text=True)
    assert response.get_json()["error"]["code"] == "session_refused"


def test_the_workflow_uses_the_session_and_keeps_only_its_label(client, auth, monkeypatch):
    _save_session(monkeypatch)
    built = recon_report(target=SCOPE_HOST, apex=SCOPE_HOST)
    recon_calls = patch_recon_run(monkeypatch, built)

    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "session": "acme test account"},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    assert "ZZTOPSECRET" not in response.get_data(as_text=True)
    result = response.get_json()["result"]
    assert result["session"]["label"] == "acme test account"
    assert result["session"]["used"] is True
    assert "ZZTOPSECRET" not in json.dumps(result)
    # The header value is material and stays out; the label that shares a word
    # with it is a label and stays readable.
    assert result["session"]["label"] == "acme test account"
    assert recon_calls["count"] == 1

    detail = client.get(
        "/api/history/target?target=%s&program=%s" % (SCOPE_HOST, PROGRAM), headers=auth
    )
    assert "ZZTOPSECRET" not in detail.get_data(as_text=True)
    run = detail.get_json()["result"]["run"]
    assert run["session"]["label"] == "acme test account"
    assert run["session"]["account_owned"] is True


def test_a_run_that_used_a_session_says_the_chain_used_it(client, auth, monkeypatch):
    """The chain's own fetches use the session, so the note is not "no tool took
    it": the scanner cannot take headers and the run says that separately."""
    _save_session(monkeypatch)
    built = recon_report(target=SCOPE_HOST, apex=SCOPE_HOST)
    patch_recon_run(monkeypatch, built)

    response = client.post(
        "/api/workflow/recon",
        json={"target": SCOPE_HOST, "program": PROGRAM, "session": "acme test account"},
        headers=auth,
    )
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]
    note = result["session"]
    assert note["used"] is True
    assert note["used_by"] == ["recon"]
    assert "reason" not in note
