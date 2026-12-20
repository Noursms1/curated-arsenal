# -*- coding: utf-8 -*-
"""The CORS probe: what counts as a finding, and what does not."""
import importlib.util
import json
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "data", "scripts", "cors_misconfig_probe.py")
ORIGIN = "https://arsenal-probe.example"


def _tool():
    spec = importlib.util.spec_from_file_location("cors_misconfig_probe", PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_an_echoed_origin_with_credentials_is_a_firm_finding():
    tool = _tool()
    verdict = tool.judge({}, {"completed": True, "allow_origin": ORIGIN,
                              "allow_credentials": "true"}, ORIGIN)
    assert verdict["signal"] is True and verdict["confidence"] == "firm"


def test_an_echoed_origin_without_credentials_is_tentative():
    tool = _tool()
    verdict = tool.judge({}, {"completed": True, "allow_origin": ORIGIN,
                              "allow_credentials": None}, ORIGIN)
    assert verdict["signal"] is True and verdict["confidence"] == "tentative"


def test_a_wildcard_alone_is_not_a_finding():
    tool = _tool()
    verdict = tool.judge({}, {"completed": True, "allow_origin": "*",
                              "allow_credentials": None}, ORIGIN)
    assert verdict["signal"] is False


def test_a_wildcard_with_credentials_is_not_a_finding():
    """A browser refuses `*` together with credentials, so nothing is exposed."""
    tool = _tool()
    verdict = tool.judge({}, {"completed": True, "allow_origin": "*",
                              "allow_credentials": "true"}, ORIGIN)
    assert verdict["signal"] is False
    assert "browser" in verdict["why"]


def test_the_credentials_claim_needs_a_reflected_origin_and_the_header():
    """The only shape that may be called credentials access is a reflected origin
    plus `Access-Control-Allow-Credentials: true`. Anything less is not."""
    tool = _tool()
    for allow, creds, expected in (
        (ORIGIN, "true", True),
        (ORIGIN, None, True),
        ("*", "true", False),
        ("*", None, False),
    ):
        verdict = tool.judge({}, {"completed": True, "allow_origin": allow,
                                  "allow_credentials": creds}, ORIGIN)
        assert verdict["signal"] is expected, (allow, creds, verdict)


def test_another_origin_allowed_is_not_a_finding():
    tool = _tool()
    verdict = tool.judge({}, {"completed": True, "allow_origin": "https://www.example.test",
                              "allow_credentials": "true"}, ORIGIN)
    assert verdict["signal"] is False


def test_a_request_that_did_not_complete_is_never_a_finding():
    tool = _tool()
    assert tool.judge({}, {"completed": False}, ORIGIN)["signal"] is False


def test_it_refuses_to_run_past_its_budget(capsys):
    tool = _tool()
    tool.main(["--url", "https://example.test/api", "--max-requests", "1"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["status"] == "not_checked"
    assert payload["results"]["cap"] == 1


def test_no_url_is_not_checked(capsys):
    tool = _tool()
    tool.main([])
    assert json.loads(capsys.readouterr().out)["status"] == "not_checked"
