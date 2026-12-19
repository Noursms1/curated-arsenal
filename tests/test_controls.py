# -*- coding: utf-8 -*-
"""A check proves it works before its silence is read as clean."""
from __future__ import annotations

import json

from engine import controls


def test_a_check_with_a_control_gets_a_local_target():
    url = controls.url_for("xss_reflected")
    assert url and url.startswith("http://127.0.0.1:")
    assert "/reflect" in url
    assert controls.expected("xss_reflected") == "found"


def test_a_check_with_no_control_is_unproven_not_clean():
    assert controls.url_for("wprecon") is None
    result = controls.verify("wprecon")
    assert result["state"] == controls.UNPROVEN
    assert "not evidence" in result["detail"]


def test_the_control_fires_for_the_checks_we_run(monkeypatch):
    """The three checks from the last hunt are proved against their own target."""
    controls._VERIFIED.clear()
    for tool_id in ("xss_reflected", "http_security_header_scanner",
                    "cookie_security_analyzer",
                    "open_redirect_advanced_30_bypass_payload",
                    "sql_injection_error_based_time_based_boo",
                    # Proved later, each after its control was built to answer
                    # what the check actually asks: a __typename probe on the
                    # six paths it walks, and a list of ids past /api/.
                    "gql_assessor", "idor_test", "ssrf_fetch_probe",
                    "cors_misconfig_probe",
                    # Proved after the tool itself was fixed: it crashed on a check
                    # that answered with a string instead of a dict, so a working
                    # control produced no result at all.
                    "oauth_2_0_misconfig_tester_redirect_uri",
                    "http_methods_tester"):
        result = controls.verify(tool_id, timeout=60)
        assert result["state"] == controls.PROVEN, (tool_id, result)
        assert result["fired"] is True


def test_a_check_that_stays_silent_on_a_control_built_to_be_found_fails(monkeypatch):
    controls._VERIFIED.clear()

    def quiet_runner(script, argv, timeout=None):
        return {"status": "ok", "exit_code": 0, "timed_out": False, "duration_ms": 1,
                "stdout": json.dumps({"findings": []}), "stderr": ""}

    result = controls.verify("xss_reflected", runner=quiet_runner)
    assert result["state"] == controls.FAILED
    assert result["fired"] is False
    controls._VERIFIED.clear()


def test_the_summary_says_which_checks_are_unproven():
    controls._VERIFIED.clear()
    summary = controls.summarise(["xss_reflected", "wprecon"])
    assert "xss_reflected" in summary["proven"]
    assert "wprecon" in summary["unproven"]
    assert "no control" in summary["sentence"]
