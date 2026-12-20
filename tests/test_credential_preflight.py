# -*- coding: utf-8 -*-
"""A rejected credential must never come back as an empty result set."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app as A  # noqa: E402
from engine import credential_check  # noqa: E402


def test_a_rejected_credential_is_a_rejection_not_a_result(monkeypatch):
    monkeypatch.setattr(A, "_hackerone_credentials", lambda: ("someone", "a-token"))
    monkeypatch.setattr(credential_check, "check",
                        lambda u, t, **kw: {"state": credential_check.REJECTED,
                                            "detail": "the HackerOne credential was rejected (HTTP 401)",
                                            "token_page": credential_check.TOKEN_PAGE})
    with A.app.test_request_context("/api/smart_scan", method="POST"):
        try:
            A._preflight_hackerone_credentials()
        except A.ApiDenied as exc:
            assert exc.detail["reason"] == "hackerone_credentials_rejected"
            assert exc.detail["token_page"].endswith("/api_token/edit")
            assert exc.http_status == 502
            return
    raise AssertionError("a rejected credential must stop the run")


def test_no_credentials_is_attested_mode_not_a_failure(monkeypatch):
    monkeypatch.setattr(A, "_hackerone_credentials", lambda: None)
    with A.app.test_request_context("/api/smart_scan", method="POST"):
        assert A._preflight_hackerone_credentials() is None


def test_an_accepted_credential_lets_the_run_through(monkeypatch):
    monkeypatch.setattr(A, "_hackerone_credentials", lambda: ("someone", "a-token"))
    monkeypatch.setattr(credential_check, "check",
                        lambda u, t, **kw: {"state": credential_check.OK,
                                            "detail": "the credential is accepted"})
    with A.app.test_request_context("/api/smart_scan", method="POST"):
        state = A._preflight_hackerone_credentials()
    assert state["state"] == credential_check.OK


def test_rotation_is_reported_with_the_token_page():
    state = credential_check.check("u", "t", probe=lambda u, t: 200,
                                   last_verified="2026-01-01", now=1766000000 + 86400 * 400)
    assert state["rotation_due"] is True
    assert credential_check.TOKEN_PAGE in state["detail"]
