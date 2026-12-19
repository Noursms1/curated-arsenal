# -*- coding: utf-8 -*-
"""Saving a credential checks it, instead of discovering it is wrong at scan time."""
from __future__ import annotations

from engine import hackerone_api

H1_HEADERS = {"X-HackerOne-Username": "nour-h1", "X-HackerOne-Token": "h1-secret-token-value"}


def test_whoami_names_the_key_label(client, auth):
    response = client.get("/api/whoami", headers=auth)
    assert response.status_code == 200
    payload = response.get_json()
    assert payload["status"] == "ok"
    assert payload["result"]["key_label"] == "test-caller"
    assert payload["result"]["active"] is True


def test_whoami_refuses_an_unknown_key(client):
    response = client.get("/api/whoami", headers={"X-Arsenal-Key": "not-a-real-key-at-all-000000"})
    assert response.status_code == 401
    assert response.get_json()["error"]["code"] == "unauthorized"


def test_hackerone_check_reports_the_account_it_authenticated_as(client, auth, monkeypatch):
    monkeypatch.setattr(
        hackerone_api,
        "fetch_identity",
        lambda username, token, **kwargs: {"username": "nour-h1", "name": "Nour"},
    )
    response = client.post("/api/hackerone/check", headers=dict(auth, **H1_HEADERS))
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["ok"] is True
    assert result["username"] == "nour-h1"
    assert H1_HEADERS["X-HackerOne-Token"] not in response.get_data(as_text=True)


def test_hackerone_check_reports_a_refused_token_without_leaking_it(client, auth, monkeypatch):
    def refuse(username, token, **kwargs):
        raise hackerone_api.HackerOneCredentialsRejected("HackerOne rejected the API credentials.")

    monkeypatch.setattr(hackerone_api, "fetch_identity", refuse)
    response = client.post("/api/hackerone/check", headers=dict(auth, **H1_HEADERS))
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["ok"] is False
    assert result["reason"] == "credentials_rejected"
    body = response.get_data(as_text=True)
    assert H1_HEADERS["X-HackerOne-Token"] not in body
    assert H1_HEADERS["X-HackerOne-Username"] not in body


def test_hackerone_check_says_so_when_it_could_not_run(client, auth, monkeypatch):
    def unavailable(username, token, **kwargs):
        raise hackerone_api.HackerOneUnavailable("HackerOne could not be reached.")

    monkeypatch.setattr(hackerone_api, "fetch_identity", unavailable)
    response = client.post("/api/hackerone/check", headers=dict(auth, **H1_HEADERS))
    assert response.status_code == 502
    payload = response.get_json()
    assert payload["error"]["code"] == "upstream_unavailable"
    assert payload["error"]["detail"]["reason"] == "hackerone_unavailable"
    assert H1_HEADERS["X-HackerOne-Token"] not in response.get_data(as_text=True)


def test_hackerone_check_needs_the_arsenal_key_first(client):
    response = client.post(
        "/api/hackerone/check",
        headers={"X-HackerOne-Username": "someone", "X-HackerOne-Token": "something"},
    )
    assert response.status_code == 401


def test_hackerone_check_needs_both_halves(client, auth):
    response = client.post(
        "/api/hackerone/check",
        headers=dict(auth, **{"X-HackerOne-Username": "someone"}),
    )
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "hackerone_credentials_incomplete"


def test_identity_parser_reads_the_username(monkeypatch):
    class Response:
        status_code = 200

        def json(self):
            return {"data": {"attributes": {"username": "nour-h1", "name": "Nour"}}}

    import requests

    monkeypatch.setattr(requests, "get", lambda *a, **k: Response())
    identity = hackerone_api.fetch_identity("nour-h1", "token-value")
    assert identity["username"] == "nour-h1"
    assert identity["name"] == "Nour"


def test_identity_raises_rejected_on_401(monkeypatch):
    class Response:
        status_code = 401

        def json(self):
            return {}

    import requests

    monkeypatch.setattr(requests, "get", lambda *a, **k: Response())
    try:
        hackerone_api.fetch_identity("nour-h1", "token-value")
    except hackerone_api.HackerOneCredentialsRejected as exc:
        assert "token-value" not in str(exc)
    else:  # pragma: no cover - the assertion above is the point
        raise AssertionError("expected HackerOneCredentialsRejected")


def _identity_error(monkeypatch, status, payload):
    """Run fetch_identity against one canned response and return the exception."""

    class Response:
        status_code = status

        def json(self):
            return payload

    import requests

    monkeypatch.setattr(requests, "get", lambda *a, **k: Response())
    try:
        hackerone_api.fetch_identity("nour-h1", "token-value")
    except hackerone_api.HackerOneError as exc:
        return exc
    raise AssertionError("expected a HackerOneError")


def test_identity_repeats_hackerone_own_reason_on_401(monkeypatch):
    exc = _identity_error(
        monkeypatch,
        401,
        {"errors": [{"status": 401, "detail": "A Customer API token was used."}]},
    )
    assert isinstance(exc, hackerone_api.HackerOneCredentialsRejected)
    assert "A Customer API token was used." in str(exc)
    assert "token-value" not in str(exc)


def test_identity_says_what_to_check_when_hackerone_gave_no_reason(monkeypatch):
    """Both token kinds are named, because they take different Basic usernames.

    A researcher token authenticates with the HackerOne username and has no
    separate identifier (docs.hackerone.com, API Tokens for Researchers, revised
    2026-11-04). An organization token authenticates with the identifier chosen
    in Organization Settings, API Tokens. Telling him the identifier is the only
    right answer would break a working researcher setup.
    """
    exc = _identity_error(monkeypatch, 401, {"errors": [{"status": 401}]})
    text = str(exc)
    assert "HackerOne username" in text
    assert "Organization Settings" in text
    assert "token-value" not in text


def test_identity_403_is_not_reported_as_a_bad_credential(monkeypatch):
    exc = _identity_error(monkeypatch, 403, {"errors": [{"status": 403}]})
    assert isinstance(exc, hackerone_api.HackerOneCredentialsRejected)
    text = str(exc)
    assert "does not allow this action" in text
    assert "rejected the API credentials" not in text


def test_identity_429_is_not_a_credential_verdict(monkeypatch):
    exc = _identity_error(monkeypatch, 429, {"errors": [{"status": 429}]})
    assert isinstance(exc, hackerone_api.HackerOneUnavailable)
    assert "rate limiting" in str(exc)


def test_identity_survives_a_body_it_cannot_read(monkeypatch):
    class Response:
        status_code = 401

        def json(self):
            raise ValueError("not json")

    import requests

    monkeypatch.setattr(requests, "get", lambda *a, **k: Response())
    try:
        hackerone_api.fetch_identity("nour-h1", "token-value")
    except hackerone_api.HackerOneCredentialsRejected as exc:
        assert "rejected the API credentials" in str(exc)
        assert "token-value" not in str(exc)
    else:  # pragma: no cover - the assertion above is the point
        raise AssertionError("expected HackerOneCredentialsRejected")


def test_identity_never_puts_the_detail_ahead_of_the_token(monkeypatch):
    """The detail is HackerOne's text, but the token must not reach the message."""
    exc = _identity_error(
        monkeypatch,
        401,
        {"errors": [{"status": 401, "detail": "Unknown username or wrong token."}]},
    )
    assert "Unknown username or wrong token." in str(exc)
    assert "token-value" not in str(exc)
