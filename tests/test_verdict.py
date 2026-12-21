# -*- coding: utf-8 -*-
"""The verdict layer: the three words, and the control that tells them apart.

A verdict is only worth something if the machinery can be caught being wrong in
both directions: calling a run that examined nothing clean, and calling a run
that did the work unproven. So the control comes first, and it is a set of small
tools that run through the real runner and the real payload builder, exactly the
way a catalogue tool runs:

    counts_real         three real requests, counted by the contract's counter,
                        nothing found                      -> clean-checked
    counts_zero         the counter installed, zero sent    -> not-checked
    checks_nothing      a clean-looking payload, no count   -> not-checked
    checked_clean       a count the tool typed itself       -> not-checked
    found_with_pair     a finding with its exchange         -> found
    tentative           a detection it cannot stand behind  -> not-checked
    failed              a run that did not finish           -> not-checked

Every fixture is a real script the runner starts, and its payload goes through
the app's own payload builder, so what the control proves is the path a
catalogue tool takes and not a function called in isolation. The count each one
stands on is the one `_contract.count_requests()` keeps, which is why the
fixture that prints a number without keeping it is refused.
"""
from __future__ import annotations

import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import audit, verdict  # noqa: E402

FIXTURES = os.path.join(ROOT, "tests", "fixtures", "verdict_control")

@pytest.fixture
def control():
    """The fixtures stand on their own: their own scripts are the evidence."""
    return verdict


def _payload(name):
    """Run one fixture through the real runner and the app's own payload builder."""
    import app as app_module
    from engine import runner

    script = os.path.join(FIXTURES, "%s.py" % name)
    run = runner.run_tool(script, [])
    tool = {"id": name, "version": "1.0.0",
            "file_path": os.path.relpath(script, ROOT)}
    with app_module.app.app_context():
        return app_module._tool_payload(tool, run, scan_id="scan_control")


def _verdict(name):
    return _payload(name)["verdict"]


# --------------------------------------------------------------------------
# The control
# --------------------------------------------------------------------------
def test_the_control_goes_through_the_runner(control):
    """The count the verdict rests on is the contract's counter, not a literal."""
    payload = _payload("counts_real")
    assert payload["exit_code"] == 0
    assert payload["verdict"]["evidence"]["value"] == 3


def test_a_checked_run_with_nothing_found_is_clean_and_billable(control):
    block = _verdict("counts_real")
    assert block["verdict"] == verdict.CLEAN_CHECKED, block
    assert block["billable"] is True
    assert block["reason"] == "checked_and_clean"
    assert block["evidence"] == {"field": "requests_sent", "value": 3}
    assert "counted" in block["sentence"]


def test_a_tool_that_prints_a_clean_result_and_no_count_is_not_checked(control):
    """The case the whole layer exists for: silence dressed as a clean target."""
    block = _verdict("checks_nothing")
    assert block["verdict"] == verdict.NOT_CHECKED, block
    assert block["billable"] is False
    assert block["reason"] == "no_count"


def test_a_measured_zero_is_not_a_clean_result(control):
    block = _verdict("counts_zero")
    assert block["verdict"] == verdict.NOT_CHECKED, block
    assert block["reason"] == "evidence_zero"
    assert block["evidence"] == {"field": "requests_sent", "value": 0}


def test_a_count_the_tool_typed_itself_is_not_checked(control):
    """It prints 3 and keeps no counter, so the number is a claim, not proof."""
    assert verdict.keeps_the_count(os.path.join(FIXTURES, "checked_clean.py")) is False
    assert verdict.keeps_the_count(os.path.join(FIXTURES, "counts_real.py")) is True
    block = _verdict("checked_clean")
    assert block["verdict"] == verdict.NOT_CHECKED
    assert block["reason"] == "producer_missing"


def test_a_finding_with_its_exchange_is_found_and_billable(control):
    block = _verdict("found_with_pair")
    assert block["verdict"] == verdict.FOUND, block
    assert block["billable"] is True
    assert block["reason"] == "found_with_pair"


def test_a_tentative_detection_is_not_checked(control):
    block = _verdict("tentative")
    assert block["verdict"] == verdict.NOT_CHECKED, block
    assert block["reason"] in ("tentative_only", "diagnostics"), block


def test_a_run_that_did_not_finish_is_not_checked(control):
    block = _verdict("failed")
    assert block["verdict"] == verdict.NOT_CHECKED, block
    assert block["reason"] == "run_failed"


def test_every_payload_leaves_with_one_of_the_three(control):
    for name in ("counts_real", "counts_zero", "checks_nothing", "checked_clean",
                 "found_with_pair", "tentative", "failed"):
        block = _verdict(name)
        assert block["verdict"] in verdict.VERDICTS, (name, block)
        assert block["billable"] == (block["verdict"] in verdict.BILLABLE)
        assert block["sentence"], name


def test_a_result_that_is_not_a_payload_is_not_checked():
    block = verdict.decide(None)
    assert block["verdict"] == verdict.NOT_CHECKED
    assert block["reason"] == "no_payload"


# --------------------------------------------------------------------------
# The gate, where runs are recorded
# --------------------------------------------------------------------------
def _record(**overrides):
    payload = dict(
        scan_id="scan_gate",
        key_label="test-caller",
        program="any-program",
        scope_entry="*.any-program.test",
        verification="attested",
        attested_by="test-caller",
        tool_id="crtsh",
        tool_version="1.0.0",
        target="api.any-program.test",
        status="ok",
        http_status=200,
        verdict="found",
    )
    payload.update(overrides)
    return audit.record_run(**payload)


def test_a_record_with_no_verdict_is_refused():
    with pytest.raises(TypeError):
        audit.record_run(
            scan_id="scan_gate", key_label="k", program="p", scope_entry="e",
            verification="attested", attested_by="k", tool_id="crtsh",
            tool_version="1.0.0", target="t", status="ok", http_status=200)
    with pytest.raises(verdict.VerdictMissing):
        _record(verdict="")
    with pytest.raises(verdict.VerdictMissing):
        _record(verdict="probably fine")


def test_the_record_carries_the_verdict_and_what_it_is_worth():
    record = _record(verdict="clean-checked", verdict_reason="checked_and_clean")
    assert record["verdict"] == "clean-checked"
    assert record["verdict_reason"] == "checked_and_clean"
    assert record["billable"] is True
    other = _record(verdict="not-checked", verdict_reason="no_declaration")
    assert other["billable"] is False


# --------------------------------------------------------------------------
# The order
# --------------------------------------------------------------------------
def test_the_order_tally_counts_runs_and_never_adds_the_two():
    result = verdict.tally(["found", "clean-checked", "not-checked", "not-checked",
                            {"verdict": "not-checked"}, "nonsense", None])
    assert result["counts"] == {"found": 1, "clean-checked": 1, "not-checked": 3}
    assert result["billable"] == 2
    assert result["not_billable"] == 3
    assert result["total"] == 5
    assert "2 of 5" in result["sentence"]


# --------------------------------------------------------------------------
# The route
# --------------------------------------------------------------------------
def _attested_run(client, monkeypatch, declare_tools, stdout):
    from app import runner

    monkeypatch.setattr(
        runner, "run_tool",
        lambda *a, **k: {"status": "ok", "exit_code": 0, "stdout": stdout,
                         "stderr": "", "timed_out": False, "duration_ms": 3},
    )
    return client.post(
        "/api/run_tool/crtsh",
        json={"args": ["api.any-program.test"], "program": "any-program",
              "allow_attested": True, "scope_entry": "*.any-program.test"},
        headers={"X-Arsenal-Key": "test-key-0123456789abcdefghijklmnop"},
    )


def test_the_run_route_puts_the_verdict_on_the_envelope(
        profile, client, monkeypatch, declare_tools):
    """A caller reading the response sees what the run was worth without digging."""
    declare_tools("crtsh")
    response = _attested_run(client, monkeypatch, declare_tools,
                             json.dumps({"status": "completed", "findings": [],
                                         "requests_sent": 2}))
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()
    assert body["verdict"] == "clean-checked", body.get("verdict")
    assert body["billable"] is True
    assert body["result"]["verdict"]["reason"] == "checked_and_clean"


def test_a_run_with_no_count_leaves_as_not_checked(profile, client, monkeypatch,
                                                   declare_tools):
    declare_tools("crtsh")
    response = _attested_run(client, monkeypatch, declare_tools, "{}")
    assert response.status_code == 200, response.get_data(as_text=True)
    body = response.get_json()
    assert body["verdict"] == "not-checked"
    assert body["billable"] is False
