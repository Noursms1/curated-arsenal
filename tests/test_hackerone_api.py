# -*- coding: utf-8 -*-
"""The HackerOne scope lookup: mapping, caching, and no credential leaks."""
from __future__ import annotations

import pytest

from engine import hackerone_api
from engine.hackerone_api import (
    HackerOneCredentialsRejected,
    HackerOneUnavailable,
    ProgramScope,
    ScopeCache,
    fetch_program_scope,
    parse_assets,
)


def test_in_scope_and_out_of_scope_are_split():
    payload = {
        "data": [
            {"attributes": {"asset_type": "WILDCARD", "asset_identifier": "*.example.com"}},
            {
                "attributes": {
                    "asset_type": "URL",
                    "asset_identifier": "https://api.example.com/v1",
                    "eligible_for_submission": True,
                }
            },
            {
                "attributes": {
                    "asset_type": "DOMAIN",
                    "asset_identifier": "legacy.example.com",
                    "eligible_for_submission": False,
                }
            },
            {"attributes": {"asset_type": "SOURCE_CODE", "asset_identifier": "github.com/x/y"}},
            {"attributes": {"asset_type": "IP_ADDRESS", "asset_identifier": "203.0.113.9"}},
        ]
    }
    assets, excluded = parse_assets(payload)
    labels = [asset.label for asset in assets]
    assert "*.example.com" in labels
    assert "api.example.com" in labels
    assert "203.0.113.9" in labels
    assert all("github.com" not in label for label in labels)
    assert [asset.label for asset in excluded] == ["legacy.example.com"]


class _Response:
    def __init__(self, status=200, payload=None, links=None):
        self.status_code = status
        self._payload = payload or {"data": []}
        self._links = links or {}

    def json(self):
        if self._payload is None:
            raise ValueError("not json")
        payload = dict(self._payload)
        payload["links"] = self._links
        return payload


class _FakeRequests:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = 0

    def get(self, *args, **kwargs):
        url = str(args[0] if args else kwargs.get("url", ""))
        self.calls += 1
        if "scope_exclusions" in url:
            # a program's own exclusions are a separate call, empty by default
            return _Response()
        if "structured_scopes" not in url and "/hackers/programs/" in url:
            # the program record: empty by default, never taken from the queue
            return _Response()
        response = self.responses.pop(0) if self.responses else _Response()
        if isinstance(response, Exception):
            raise response
        return response


@pytest.fixture(autouse=True)
def clear_cache():
    hackerone_api.CACHE.clear()
    yield
    hackerone_api.CACHE.clear()


def _install(monkeypatch, fake):
    monkeypatch.setitem(__import__("sys").modules, "requests", fake)
    return fake


def test_lookup_returns_a_scope(monkeypatch):
    fake = _install(
        monkeypatch,
        _FakeRequests(
            [
                _Response(
                    payload={
                        "data": [
                            {
                                "attributes": {
                                    "asset_type": "DOMAIN",
                                    "asset_identifier": "api.example.com",
                                }
                            }
                        ]
                    }
                )
            ]
        ),
    )
    scope = fetch_program_scope("example-program", "user", "token")
    assert [asset.label for asset in scope.assets] == ["api.example.com"]
    # the structured scope, the program record, and its exclusions
    assert fake.calls == 3


def test_second_lookup_comes_from_the_cache(monkeypatch):
    fake = _install(
        monkeypatch,
        _FakeRequests(
            [
                _Response(
                    payload={
                        "data": [
                            {
                                "attributes": {
                                    "asset_type": "DOMAIN",
                                    "asset_identifier": "api.example.com",
                                }
                            }
                        ]
                    }
                )
            ]
        ),
    )
    fetch_program_scope("example-program", "user", "token")
    fetch_program_scope("example-program", "user", "token")
    fetch_program_scope("example-program", "user", "token")
    assert fake.calls == 3


def test_cache_is_per_account(monkeypatch):
    fake = _install(
        monkeypatch,
        _FakeRequests(
            [
                _Response(
                    payload={
                        "data": [
                            {
                                "attributes": {
                                    "asset_type": "DOMAIN",
                                    "asset_identifier": "a.example.com",
                                }
                            }
                        ]
                    }
                ),
                _Response(
                    payload={
                        "data": [
                            {
                                "attributes": {
                                    "asset_type": "DOMAIN",
                                    "asset_identifier": "b.example.com",
                                }
                            }
                        ]
                    }
                ),
            ]
        ),
    )
    first = fetch_program_scope("example-program", "user-a", "token")
    second = fetch_program_scope("example-program", "user-b", "token")
    assert fake.calls == 6
    assert first.assets[0].label != second.assets[0].label


def test_cache_expires():
    """The clock is injected: a zero-second TTL is a race, not a test.

    With seconds=0 the entry expires only if time has advanced since the write,
    and a platform whose clock ticks coarsely can leave the two readings equal,
    which made this fail on Windows and pass on Linux.
    """
    now = [100.0]
    cache = ScopeCache(seconds=60, clock=lambda: now[0])
    scope = ProgramScope(program="p", assets=[])
    cache.set("k", scope)
    assert cache.get("k") is scope

    now[0] += 59.0
    assert cache.get("k") is scope

    now[0] += 2.0
    assert cache.get("k") is None
    # and it stays gone
    assert cache.get("k") is None


def test_rejected_credentials_raise_and_leak_nothing(monkeypatch):
    _install(monkeypatch, _FakeRequests([_Response(status=401)]))
    with pytest.raises(HackerOneCredentialsRejected) as error:
        fetch_program_scope("example-program", "nour-h1-account", "super-secret-token")
    assert "super-secret-token" not in str(error.value)
    # The username is a credential too. A one-word username like "user" made this
    # assertion pass on any sentence containing "username", so it names a value
    # that cannot occur by accident.
    assert "nour-h1-account" not in str(error.value)


def test_unknown_program_is_unavailable(monkeypatch):
    _install(monkeypatch, _FakeRequests([_Response(status=404)]))
    with pytest.raises(HackerOneUnavailable) as error:
        fetch_program_scope("example-program", "user", "token")
    assert "member" in str(error.value)


def test_network_failure_is_unavailable(monkeypatch):
    _install(monkeypatch, _FakeRequests([RuntimeError("connection reset")]))
    with pytest.raises(HackerOneUnavailable):
        fetch_program_scope("example-program", "user", "token")


def test_empty_scope_is_unavailable(monkeypatch):
    _install(monkeypatch, _FakeRequests([_Response(payload={"data": []})]))
    with pytest.raises(HackerOneUnavailable):
        fetch_program_scope("example-program", "user", "token")


def test_pagination_follows_the_next_link(monkeypatch):
    fake = _install(
        monkeypatch,
        _FakeRequests(
            [
                _Response(
                    payload={
                        "data": [
                            {
                                "attributes": {
                                    "asset_type": "DOMAIN",
                                    "asset_identifier": "a.example.com",
                                }
                            }
                        ]
                    },
                    links={"next": "yes"},
                ),
                _Response(
                    payload={
                        "data": [
                            {
                                "attributes": {
                                    "asset_type": "DOMAIN",
                                    "asset_identifier": "b.example.com",
                                }
                            }
                        ]
                    }
                ),
            ]
        ),
    )
    scope = fetch_program_scope("example-program", "user", "token")
    assert fake.calls == 4
    assert {asset.label for asset in scope.assets} == {"a.example.com", "b.example.com"}


def test_credentials_present_helper():
    assert hackerone_api.credentials_present("u", "t") is True
    assert hackerone_api.credentials_present("u", "") is False
    assert hackerone_api.credentials_present("", "t") is False
