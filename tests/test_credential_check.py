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
