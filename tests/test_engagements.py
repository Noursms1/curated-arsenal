# -*- coding: utf-8 -*-
"""Scope matching and the per-engagement scope store."""
from __future__ import annotations

import json

import pytest

from engine.engagements import (
    EngagementError,
    EngagementStore,
    build_engagement,
    normalise_program,
)
from engine.scope import InvalidTarget, ScopeDenied, extract_host

from conftest import PROGRAM, SCOPE_HOST, WILDCARD_ZONE, engagement_record


# ---------------------------------------------------------------- targets
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("example.com", "example.com"),
        ("Example.COM", "example.com"),
        ("https://example.com/a/b?c=1", "example.com"),
        ("http://example.com:8443", "example.com"),
        ("example.com:443", "example.com"),
        ("example.com.", "example.com"),
        ("192.0.2.10", "192.0.2.10"),
        ("[2001:db8::1]", "2001:db8::1"),
    ],
)
def test_extract_host(raw, expected):
    assert extract_host(raw) == expected


@pytest.mark.parametrize("raw", ["", "   ", "not a host", "localhost", "a" * 300, "exa mple.com"])
def test_extract_host_rejects_junk(raw):
    with pytest.raises(InvalidTarget):
        extract_host(raw)


# ---------------------------------------------------------------- programs
@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Example-Program", "example-program"),
        ("https://hackerone.com/example-program", "example-program"),
        ("https://hackerone.com/example-program/policy_scopes", "example-program"),
        ("@example-program", "example-program"),
    ],
)
def test_normalise_program(raw, expected):
    assert normalise_program(raw) == expected


@pytest.mark.parametrize(
    "raw",
    ["", "../etc/passwd", "https://evil.test/example", "pro gram", "a/b", "x" * 100],
)
def test_normalise_program_rejects_bad_input(raw):
    with pytest.raises(EngagementError):
        normalise_program(raw)


# ---------------------------------------------------------------- matching
def test_exact_asset_matches_only_that_host(store):
    authorization = store.authorize(PROGRAM, SCOPE_HOST)
    assert authorization.program == PROGRAM
    assert authorization.asset == SCOPE_HOST
    assert authorization.asset_type == "exact"
    assert authorization.source == "manual"
    # A parent domain entry must not authorise a subdomain.
    with pytest.raises(ScopeDenied) as denied:
        store.authorize(PROGRAM, "api.%s" % SCOPE_HOST)
    assert denied.value.reason == "not_in_scope"


def test_wildcard_matches_subdomains_but_not_the_apex(store):
    assert store.authorize(PROGRAM, "a.%s" % WILDCARD_ZONE).asset == "*.%s" % WILDCARD_ZONE
    assert store.authorize(PROGRAM, "deep.a.%s" % WILDCARD_ZONE).asset == "*.%s" % WILDCARD_ZONE
    with pytest.raises(ScopeDenied):
        store.authorize(PROGRAM, WILDCARD_ZONE)


def test_out_of_scope_wins_over_wildcard(store):
    with pytest.raises(ScopeDenied) as denied:
        store.authorize(PROGRAM, "blocked.%s" % WILDCARD_ZONE)
    assert denied.value.reason == "out_of_scope"


def test_cidr_asset(store):
    assert store.authorize(PROGRAM, "192.0.2.55").asset == "192.0.2.0/24"
    with pytest.raises(ScopeDenied):
        store.authorize(PROGRAM, "192.0.3.55")


def test_unknown_program_is_refused(store):
    with pytest.raises(ScopeDenied) as denied:
        store.authorize("not-registered", SCOPE_HOST)
    assert denied.value.reason == "program_not_registered"


def test_denial_message_does_not_list_scope_entries(store):
    with pytest.raises(ScopeDenied) as denied:
        store.authorize(PROGRAM, "elsewhere.test")
    assert SCOPE_HOST not in denied.value.message
    assert WILDCARD_ZONE not in denied.value.message


# ---------------------------------------------------------------- storage
def test_save_and_reload_round_trip(tmp_path):
    store = EngagementStore(str(tmp_path / "eng"))
    engagement = build_engagement(
        program="new-program",
        assets=["api.new.test", "*.new.test"],
        out_of_scope=["blog.new.test"],
        rate_limit_per_minute=3,
    )
    path = store.save(engagement)
    assert path.endswith("new-program.json")
    reloaded = store.get("new-program")
    assert reloaded is not None
    assert reloaded.rate_limit_per_minute == 3
    assert store.authorize("new-program", "api.new.test").asset == "api.new.test"
    assert store.authorize("new-program", "x.new.test").asset == "*.new.test"
    with pytest.raises(ScopeDenied):
        store.authorize("new-program", "blog.new.test")


def test_empty_store_authorises_nothing(tmp_path):
    store = EngagementStore(str(tmp_path / "empty"))
    with pytest.raises(ScopeDenied) as denied:
        store.authorize(PROGRAM, SCOPE_HOST)
    assert denied.value.reason == "program_not_registered"
    assert store.summary()["engagement_count"] == 0


def test_broken_engagement_file_authorises_nothing(tmp_path):
    directory = tmp_path / "broken"
    directory.mkdir()
    (directory / "bad.json").write_text("{not json", encoding="utf-8")
    store = EngagementStore(str(directory))
    assert store.get("bad") is None
    with pytest.raises(ScopeDenied):
        store.authorize("bad", SCOPE_HOST)


def test_engagement_without_assets_is_rejected(tmp_path):
    directory = tmp_path / "noassets"
    directory.mkdir()
    (directory / "x.json").write_text(
        json.dumps({"program": "x", "assets": []}), encoding="utf-8"
    )
    store = EngagementStore(str(directory))
    assert store.get("x") is None
    with pytest.raises(EngagementError):
        build_engagement(program="x", assets=[])


def test_delete_removes_the_engagement(store):
    assert store.delete(PROGRAM) is True
    assert store.get(PROGRAM) is None
    assert store.delete(PROGRAM) is False


def test_list_summaries_do_not_carry_asset_values(store):
    summaries = [engagement.summary() for engagement in store.list()]
    assert summaries and summaries[0]["program"] == PROGRAM
    assert "assets" not in summaries[0]
    assert "out_of_scope" not in summaries[0]


def test_scope_stored_at_is_recorded(store):
    authorization = store.authorize(PROGRAM, SCOPE_HOST)
    assert authorization.scope_stored_at == engagement_record()["stored_at"]
