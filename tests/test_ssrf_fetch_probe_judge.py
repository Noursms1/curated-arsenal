# -*- coding: utf-8 -*-
"""The SSRF probe: a refusal is not a fetch."""
import importlib.util
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATH = os.path.join(ROOT, "data", "scripts", "ssrf_fetch_probe.py")


def _tool():
    spec = importlib.util.spec_from_file_location("ssrf_fetch_probe", PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rec(status, body="", completed=True):
    return {"completed": completed, "status_code": status, "body": body,
            "response_length": len(body)}


def test_a_waf_block_page_is_not_a_server_side_fetch():
    """The case that produced four false highs against docs.superhuman.com."""
    tool = _tool()
    verdict = tool.judge(
        _rec(403, '<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">'
                  "<HTML><HEAD><TITLE>403 Forbidden</TITLE></HEAD></HTML>"),
        _rec(302, ""),
    )
    assert verdict["signal"] is False
    assert "not a fetch" in verdict["why"]


def test_an_error_status_against_a_served_control_is_never_a_fetch():
    tool = _tool()
    for status in (400, 401, 403, 406, 429, 500, 503):
        verdict = tool.judge(_rec(status, "error"), _rec(200, "fine"))
        assert verdict["signal"] is False, status


def test_a_served_candidate_with_different_content_is_still_a_finding():
    tool = _tool()
    verdict = tool.judge(_rec(200, "ami-id: i-1234567890abcdef0\nhostname: ip-10-0-0-1"),
                         _rec(200, "ok"))
    assert verdict["signal"] is True


def test_two_refusals_are_not_a_finding():
    tool = _tool()
    assert tool.judge(_rec(403, "no"), _rec(403, "no"))["signal"] is False


def test_a_candidate_that_did_not_complete_is_not_a_finding():
    tool = _tool()
    assert tool.judge(_rec(0, "", completed=False), _rec(200, "ok"))["signal"] is False


def test_a_redirect_that_echoes_the_value_double_encoded_is_not_a_fetch():
    """docs.superhuman.com answered 302 with the value encoded twice in Location."""
    tool = _tool()
    value = "http://[0:0:0:0:0:0:0:1]/"
    from urllib.parse import quote
    once = quote(value, safe="")
    twice = quote(once, safe="")
    cand = {"completed": True, "status_code": 302, "request_url":
            "https://docs.superhuman.com/docs?q=" + once,
            "body": "Found. Redirecting to /v1/mediator/initiate?goNext=%2Fdocs%3Fq%3D" + twice}
    ctrl = {"completed": True, "status_code": 302, "request_url":
            "https://docs.superhuman.com/docs?q=http%3A%2F%2Fc.invalid%2Fcccccccc",
            "body": "Found. Redirecting to /v1/mediator/initiate?goNext=%2Fdocs%3Fq%3D"
                    "http%253A%252F%252Fc.invalid%252Fcccccccc&initiate_reason=serverError"}
    verdict = tool.judge(cand, ctrl)
    assert verdict["signal"] is False, verdict
