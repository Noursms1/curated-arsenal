# -*- coding: utf-8 -*-
"""Two program sources behind one interface, and which one wins when both answer."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from engine import hackerone_api, intigriti_api, program_sources
from engine.hackerone_api import ProgramScope
from engine.scope import Asset

FIXTURES = Path(__file__).parent / "fixtures" / "intigriti"
H1 = ("nour-h1", "h1-secret-token-value")
INTIGRITI = ("pat-0123456789abcdef", "nour")


def fixture(name="program_detail.json"):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


@pytest.fixture
def both_sources(monkeypatch):
    """Both platforms know the same program, with different asset counts."""

    def h1_scope(program, username, token):
        return ProgramScope(
            program=program,
            assets=[Asset("wildcard", "acme.example"), Asset("exact", "api.acme.example")],
            fetched_at="2026-12-19T09:00:00Z",
        )

    monkeypatch.setattr(hackerone_api, "fetch_program_scope", h1_scope)
    monkeypatch.setattr(
        intigriti_api, "fetch_program",
        lambda program_id, pat, timeout=15: intigriti_api.parse_program(
            fixture(), fetched_at="2026-12-19T10:00:00Z"
        ),
    )


def test_no_configured_source_says_what_to_send():
    with pytest.raises(LookupError) as caught:
        program_sources.resolve("acme")
    assert "X-Intigriti-Token" in str(caught.value)


def test_hackerone_alone_resolves_the_way_it_always_did(monkeypatch):
    monkeypatch.setattr(
        hackerone_api, "fetch_program_scope",
        lambda program, username, token: ProgramScope(program=program, assets=[]),
    )
    record = program_sources.resolve("acme", hackerone=H1)
    assert record.source == "hackerone"
    assert record.profile is None
    assert record.rate_per_second is None
    assert record.headers == {}


def test_intigriti_alone_brings_its_rules_with_its_scope(both_sources):
    record = program_sources.resolve("acme", intigriti=INTIGRITI)
    assert record.source == "intigriti"
    assert record.handle == "acme"
    assert record.rate_per_second == 5
    assert record.headers == {"X-Bug-Bounty": "Intigriti-nour"}
    assert record.profile["automation"]["state"] == "allowed"


def test_when_both_have_it_intigriti_wins_and_the_other_is_named(both_sources):
    record = program_sources.resolve("acme", hackerone=H1, intigriti=INTIGRITI)
    assert record.source == "intigriti"
    assert [item["source"] for item in record.also_on] == ["hackerone"]
    assert record.also_on[0]["asset_count"] == 2
    assert record.also_on[0]["used"] is False
    assert "Intigriti's rules of engagement win" in record.also_on[0]["why"]
    # The scope is the chosen source's, never a union of the two.
    assert len(record.scope.assets) == 3


def test_prefer_sends_the_lookup_to_the_named_source(both_sources):
    record = program_sources.resolve(
        "acme", hackerone=H1, intigriti=INTIGRITI, prefer="hackerone"
    )
    assert record.source == "hackerone"
    assert record.also_on[0]["source"] == "intigriti"


def test_an_unknown_preference_is_refused():
    with pytest.raises(ValueError):
        program_sources.resolve("acme", hackerone=H1, prefer="bugcrowd")


def test_a_source_that_fails_is_reported_and_the_other_answers(both_sources, monkeypatch):
    def rejected(program_id, pat, timeout=15):
        raise intigriti_api.IntigritiCredentialsRejected("Intigriti rejected the token.")

    monkeypatch.setattr(intigriti_api, "fetch_program", rejected)
    record = program_sources.resolve("acme", hackerone=H1, intigriti=INTIGRITI)
    assert record.source == "hackerone"
    assert any("intigriti could not answer" in note for note in record.notes)


def test_nothing_answering_is_one_error_naming_both(both_sources, monkeypatch):
    def rejected(program_id, pat, timeout=15):
        raise intigriti_api.IntigritiCredentialsRejected("Intigriti rejected the token.")

    def unavailable(program, username, token):
        raise hackerone_api.HackerOneUnavailable("HackerOne could not be reached.")

    monkeypatch.setattr(intigriti_api, "fetch_program", rejected)
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", unavailable)
    with pytest.raises(LookupError) as caught:
        program_sources.resolve("acme", hackerone=H1, intigriti=INTIGRITI)
    assert "intigriti" in str(caught.value) and "hackerone" in str(caught.value)


def test_the_precedence_rule_is_written_down():
    assert "never merged" in program_sources.PRECEDENCE
    assert "Intigriti" in program_sources.PRECEDENCE
