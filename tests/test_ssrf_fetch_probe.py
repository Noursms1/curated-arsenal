# -*- coding: utf-8 -*-
"""The SSRF probe keeps its pairs and refuses to overrun its budget."""
import importlib.util
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "data", "scripts", "ssrf_fetch_probe.py")


def _tool():
    spec = importlib.util.spec_from_file_location("ssrf_fetch_probe", PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_control_has_the_same_length_and_cannot_resolve():
    tool = _tool()
    for candidate in tool.CANDIDATES:
        control = tool.control_for(candidate)
        assert len(control) == len(candidate), (candidate, control)
        assert "c.invalid" in control


def test_a_body_that_matches_its_control_is_not_a_signal():
    tool = _tool()
    same = {"completed": True, "status_code": 200, "response_length": 40,
            "body": "no fetch"}
    verdict = tool.judge(same, dict(same))
    assert verdict["signal"] is False


def test_a_length_difference_is_a_signal():
    tool = _tool()
    candidate = {"completed": True, "status_code": 200, "response_length": 400,
                 "body": "role-name: control-instance-role"}
    control = {"completed": True, "status_code": 200, "response_length": 8,
               "body": "no fetch"}
    assert tool.judge(candidate, control)["signal"] is True


def test_a_metadata_marker_the_control_lacks_is_a_signal():
    tool = _tool()
    candidate = {"completed": True, "status_code": 200, "response_length": 30,
                 "body": "role-name: x"}
    control = {"completed": True, "status_code": 200, "response_length": 28,
               "body": "no fetch!!!!!"}
    assert tool.judge(candidate, control)["signal"] is True


def test_a_candidate_that_did_not_complete_is_never_a_finding():
    tool = _tool()
    candidate = {"completed": False, "error": "ConnectionError"}
    control = {"completed": True, "status_code": 200, "response_length": 8,
               "body": "no fetch"}
    assert tool.judge(candidate, control)["signal"] is False


def test_it_refuses_to_run_past_its_budget(capsys):
    tool = _tool()
    tool.main(["--url", "http://example.test/f?url=1", "--max-requests", "2"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "not_checked"
    assert "cap" in payload["summary"] or payload["results"]["cap"] == 2


def test_a_url_with_no_parameter_is_not_checked(capsys):
    tool = _tool()
    tool.main(["http://example.test/plain"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "not_checked"
