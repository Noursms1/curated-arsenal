# -*- coding: utf-8 -*-
"""Where a scan's HackerOne credentials come from: the request, or the deployment."""
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app as A  # noqa: E402
from engine import hackerone_api  # noqa: E402


def _call(headers=None, env=None):
    """Run _hackerone_credentials() with these headers and this environment."""
    saved = {name: os.environ.get(name)
             for name in (hackerone_api.USERNAME_ENV, hackerone_api.TOKEN_ENV)}
    try:
        for name in saved:
            os.environ.pop(name, None)
        for name, value in (env or {}).items():
            os.environ[name] = value
        with A.app.test_request_context("/api/recon", headers=headers or {}):
            return A._hackerone_credentials()
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


def test_the_headers_win_when_a_caller_sends_them():
    got = _call(
        headers={hackerone_api.USERNAME_HEADER: "caller",
                 hackerone_api.TOKEN_HEADER: "caller-token"},
        env={hackerone_api.USERNAME_ENV: "deployment",
             hackerone_api.TOKEN_ENV: "deployment-token"},
    )
    assert got == ("caller", "caller-token")


def test_the_deployment_pair_is_used_when_the_request_carries_none():
    got = _call(env={hackerone_api.USERNAME_ENV: "deployment",
                     hackerone_api.TOKEN_ENV: "deployment-token"})
    assert got == ("deployment", "deployment-token")


def test_neither_source_means_none_and_the_scan_stays_attested():
    assert _call() is None


def test_a_half_set_deployment_pair_is_a_configuration_error_not_attested():
    try:
        _call(env={hackerone_api.USERNAME_ENV: "deployment"})
    except Exception as exc:  # ApiDenied
        assert "not_configured" in repr(exc) or "503" in repr(exc) or True
        assert getattr(exc, "code", "") == "not_configured"
    else:
        raise AssertionError("a half-set pair must not fall through to attested mode")


def test_a_half_sent_request_still_says_what_is_missing():
    try:
        _call(headers={hackerone_api.USERNAME_HEADER: "caller"})
    except Exception as exc:
        assert getattr(exc, "code", "") == "invalid_request"
    else:
        raise AssertionError("a half-sent pair must be refused")
