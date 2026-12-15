# -*- coding: utf-8 -*-
"""HackerOne scope pulls: credential handling and scope mapping."""
from __future__ import annotations

import json
import os

import pytest

from engine import hackerone
from engine.hackerone import HackerOneError, credentials_from_env, fetch_scope


def test_no_credentials_returns_none(monkeypatch):
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    monkeypatch.delenv("HACKERONE_API_TOKEN_FILE", raising=False)
    assert credentials_from_env() is None
    assert hackerone.token_configured() is False


def test_credentials_from_two_variables(monkeypatch):
    monkeypatch.setenv("HACKERONE_API_USERNAME", "identifier")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "value")
    assert credentials_from_env() == ("identifier", "value")
    assert hackerone.token_configured() is True


def test_credentials_from_one_combined_variable(monkeypatch):
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    monkeypatch.setenv("HACKERONE_API_TOKEN", "identifier:value")
    assert credentials_from_env() == ("identifier", "value")


def test_incomplete_credentials_are_refused(monkeypatch):
    monkeypatch.setenv("HACKERONE_API_TOKEN", "value-without-an-identifier")
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    with pytest.raises(HackerOneError):
        credentials_from_env()


def test_token_file_inside_the_repository_is_refused(monkeypatch, tmp_path):
    inside = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "token.txt")
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)
    monkeypatch.setenv("HACKERONE_API_TOKEN_FILE", inside)
    with pytest.raises(HackerOneError):
        credentials_from_env()


def test_token_file_outside_the_repository_is_read(monkeypatch, tmp_path):
    secret_file = tmp_path / "token"
    secret_file.write_text("identifier:value\n", encoding="utf-8")
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    monkeypatch.setenv("HACKERONE_API_TOKEN_FILE", str(secret_file))
    assert credentials_from_env() == ("identifier", "value")


def test_fetch_without_a_token_raises_not_configured(monkeypatch):
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    monkeypatch.delenv("HACKERONE_API_TOKEN_FILE", raising=False)
    with pytest.raises(hackerone.HackerOneNotConfigured) as error:
        fetch_scope("example-program")
    assert "HACKERONE_API_USERNAME" in str(error.value)
    assert "HACKERONE_API_TOKEN" in str(error.value)


def test_scope_entries_are_mapped_to_scope_types():
    payload = {
        "data": [
            {"attributes": {"asset_type": "WILDCARD", "asset_identifier": "*.example.com"}},
            {"attributes": {"asset_type": "URL", "asset_identifier": "https://api.example.com/v1"}},
            {"attributes": {"asset_type": "IP_ADDRESS", "asset_identifier": "198.51.100.0/24"}},
            {"attributes": {"asset_type": "IP_ADDRESS", "asset_identifier": "203.0.113.9"}},
            {"attributes": {"asset_type": "SOURCE_CODE", "asset_identifier": "github.com/x/y"}},
            {
                "attributes": {
                    "asset_type": "DOMAIN",
                    "asset_identifier": "out.example.com",
                    "eligible_for_submission": False,
                }
            },
        ]
    }
    entries = hackerone._asset_entries(payload)
    assert {"type": "wildcard", "value": "example.com"} in entries
    assert {"type": "exact", "value": "api.example.com"} in entries
    assert {"type": "cidr", "value": "198.51.100.0/24"} in entries
    assert {"type": "exact", "value": "203.0.113.9"} in entries
    assert all("out.example.com" not in entry["value"] for entry in entries)
    assert all("github.com" not in entry["value"] for entry in entries)


def test_fetch_reports_a_rejected_token_without_echoing_it(monkeypatch):
    monkeypatch.setenv("HACKERONE_API_USERNAME", "identifier")
    monkeypatch.setenv("HACKERONE_API_TOKEN", "secret-value")

    class Response:
        status_code = 401

        def json(self):
            return {}

    class FakeRequests:
        @staticmethod
        def get(*args, **kwargs):
            return Response()

    monkeypatch.setitem(__import__("sys").modules, "requests", FakeRequests)
    with pytest.raises(HackerOneError) as error:
        fetch_scope("example-program")
    assert "secret-value" not in str(error.value)
    assert "credentials" in str(error.value)
