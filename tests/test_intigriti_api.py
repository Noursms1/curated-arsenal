# -*- coding: utf-8 -*-
"""The Intigriti researcher API: parsing, auth negotiation, and no token leaks.

No test here reaches the network. The HTTP client is replaced, and the fixtures
are the shapes the published OpenAPI definitions describe, because the API
answers 401 without a token and a real program cannot be fetched without one.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path

import pytest

from engine import intigriti_api
from engine.intigriti_api import (
    IntigritiCredentialsRejected,
    IntigritiForbidden,
    IntigritiUnavailable,
    assets_of,
    auth_headers,
    fetch_program,
    fetch_program_scope,
    parse_activities,
    parse_program,
    parse_programs,
    scope_from,
)

FIXTURES = Path(__file__).parent / "fixtures" / "intigriti"
PAT = "pat-0123456789abcdef"


def fixture(name):
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def program(name="program_detail.json"):
    return parse_program(fixture(name), fetched_at="2026-12-19T10:00:00Z")


def test_program_detail_is_mapped_field_by_field():
    record = program()
    assert record.program_id == "9f1c2d7a-4b8e-4f0d-9c3a-5b7e1f2d4c6a"
    assert record.handle == "acme"
    assert record.name == "Acme Corporation"
    assert record.status == "Open"
    assert record.type == "Bug bounty"
    assert record.confidentiality == "Public"
    assert record.web_link.endswith("/acme/acme/detail")
    assert record.domains_version_id == "1a2b3c4d-0000-4000-8000-000000000001"
    assert record.domains_created_at == 1797536000


def test_rules_of_engagement_fields_are_read_as_data():
    rules = program().rules
    assert rules is not None
    assert rules.version_id == "7c9e6679-7425-40de-944b-e07fc1f90ae7"
    assert rules.requirements.automated_tooling == 5
    assert rules.requirements.user_agent == "Mozilla/5.0 Intigriti-Researcher/<username>"
    assert rules.requirements.request_header == "X-Bug-Bounty: Intigriti-<username>"
    assert rules.requirements.intigriti_me is True
    assert rules.safe_harbour is True


def test_a_null_rate_is_none_and_not_a_refusal():
    rules = program("program_no_rate.json").rules
    assert rules.requirements.automated_tooling is None
    assert rules.safe_harbour is False


def test_a_program_without_rules_has_no_rules():
    assert program("program_no_rules.json").rules is None


def test_the_program_url_comes_from_the_api_and_the_company_handle_is_read_from_it():
    """The first path segment of a program URL is the company handle, not the program's.

    On app.intigriti.com /researcher/programs/<company>/<program>/detail, the two
    differ on real programs: aswatson/theperfumeshop opens, theperfumeshop/theperfumeshop
    answers Forbidden. A URL composed from the program handle is therefore wrong in a
    way the platform answers with an access error, so the URL is the one the API
    returned and the company handle is read out of it.
    """
    record = {
        "handle": "theperfumeshop",
        "webLinks": {"detail": "https://app.intigriti.com/researcher/programs/aswatson/theperfumeshop/detail"},
    }
    url, why = intigriti_api.program_url(record)
    assert why is None
    assert url == "https://app.intigriti.com/researcher/programs/aswatson/theperfumeshop/detail"
    assert intigriti_api.company_handle(record) == "aswatson"
    assert intigriti_api.company_handle(record) != record["handle"]

    # No link on the record: no URL, and the reason says why rather than guessing one.
    url, why = intigriti_api.program_url({"handle": "theperfumeshop"})
    assert url is None
    assert "composed from the program handle" in why


def test_a_403_is_restricted_access_and_never_a_verdict_about_the_program():
    """A Forbidden is about access. The same status is what a wrong URL gets."""
    error = intigriti_api.IntigritiForbidden(intigriti_api.FORBIDDEN_MESSAGE)
    assert error.reason == "restricted"
    message = str(error).lower()
    assert "does not exist" not in message.replace("not a statement that the program does not exist", "")
    assert "restricted access" in message
    for reason in intigriti_api.FORBIDDEN_REASONS:
        assert reason in intigriti_api.FORBIDDEN_MESSAGE
    # The wrong-URL case is named, so nobody reads a 403 as "unavailable".
    assert "identity-checked" in intigriti_api.FORBIDDEN_MESSAGE


def test_domains_split_into_matchable_and_counted():
    scope = scope_from(program())
    labels = [asset.label for asset in scope.assets]
    assert "*.acme.example" in labels
    assert "api.acme.example" in labels
    assert "203.0.113.0/24" in labels
    # An Android package is in scope but a hostname scan cannot match it, and it
    # is counted rather than dropped.
    assert scope.other_assets == {"android": 1}
    assert scope.counts["matchable"] == 3
    assert scope.counts["unmatchable"] == {"android": 1}
    assert scope.counts["total"] == 4


def test_scope_carries_the_rules_the_gate_reads():
    scope = scope_from(program())
    assert scope.rate_per_second == 5
    assert scope.safe_harbour is True
    assert scope.policy.startswith("Only test accounts")
    assert scope.as_summary()["source"] == "intigriti"


def test_a_url_entry_is_matched_by_its_host():
    scope = scope_from(program())
    detail = scope.detail_for("api.acme.example")
    assert detail["identifier"] == "https://api.acme.example/v1"
    assert detail["tier"] == "Tier 2"


def test_programs_overview_is_mapped_and_raw_ids_kept():
    programs = parse_programs(fixture("programs_overview.json"))
    assert [item["handle"] for item in programs] == ["acme", "beta"]
    assert programs[1]["confidentiality"] == "Application"
    assert programs[1]["type_id"] == 2
    assert programs[0]["max_bounty"]["value"] == 5000.0


def test_activities_carry_both_versions():
    activities = parse_activities(fixture("activities.json"))
    assert activities[0]["type"] == "Domains"
    assert activities[0]["to_version_id"].endswith("0002")
    assert activities[1]["created_iso"] == "2026-12-19T00:20:00Z"


@pytest.mark.parametrize(
    "scheme,expected",
    [
        ("bearer", "Bearer " + PAT),
        (
            "basic_pair",
            "Basic " + base64.b64encode(("%s:%s" % (PAT, PAT)).encode()).decode(),
        ),
        ("basic_token", "Basic " + base64.b64encode(("%s:" % PAT).encode()).decode()),
    ],
)
def test_auth_headers_match_the_documented_schemes(scheme, expected):
    assert auth_headers(scheme, PAT) == {"Authorization": expected}


class _Response:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload if payload is not None else {}

    def json(self):
        return self._payload


def _client(responses, seen=None):
    """A stand-in requests module that answers with the queued responses."""

    class _Requests:
        @staticmethod
        def get(url, params=None, headers=None, timeout=None):
            if seen is not None:
                seen.append((url, dict(headers or {}), dict(params or {})))
            item = responses.pop(0)
            if isinstance(item, Exception):
                raise item
            return item

    return _Requests


def test_the_bearer_scheme_is_used_when_it_answers(monkeypatch):
    intigriti_api.forget_scheme(PAT)
    seen = []
    monkeypatch.setattr(
        intigriti_api, "_requests_module", lambda: _client([_Response(200, fixture("program_detail.json"))], seen)
    )
    record = fetch_program("acme", PAT)
    assert record.handle == "acme"
    assert seen[0][1]["Authorization"] == "Bearer " + PAT
    assert intigriti_api.remembered_scheme(PAT) == "bearer"


def test_a_401_falls_through_to_basic_and_the_choice_is_remembered(monkeypatch):
    intigriti_api.forget_scheme(PAT)
    seen = []
    responses = [_Response(401), _Response(200, fixture("program_detail.json"))]
    monkeypatch.setattr(intigriti_api, "_requests_module", lambda: _client(responses, seen))
    fetch_program("acme", PAT)
    assert seen[0][1]["Authorization"] == "Bearer " + PAT
    assert seen[1][1]["Authorization"].startswith("Basic ")
    assert intigriti_api.remembered_scheme(PAT) == "basic_pair"
    # The next call does not renegotiate: it goes straight to the scheme that worked.
    seen.clear()
    monkeypatch.setattr(
        intigriti_api, "_requests_module",
        lambda: _client([_Response(200, fixture("program_detail.json"))], seen),
    )
    fetch_program("acme", PAT)
    assert len(seen) == 1
    assert seen[0][1]["Authorization"].startswith("Basic ")
    intigriti_api.forget_scheme(PAT)


def test_every_scheme_refused_is_a_rejection_without_the_token(monkeypatch):
    intigriti_api.forget_scheme(PAT)
    monkeypatch.setattr(
        intigriti_api, "_requests_module",
        lambda: _client([_Response(401), _Response(401), _Response(401)]),
    )
    with pytest.raises(IntigritiCredentialsRejected) as caught:
        fetch_program("acme", PAT)
    assert PAT not in str(caught.value)
    assert "Bearer" in str(caught.value)


def test_a_403_is_reported_as_forbidden_not_as_a_bad_token(monkeypatch):
    intigriti_api.forget_scheme(PAT)
    monkeypatch.setattr(intigriti_api, "_requests_module", lambda: _client([_Response(403)]))
    with pytest.raises(IntigritiForbidden) as caught:
        fetch_program("acme", PAT)
    assert "terms" in str(caught.value)


def test_a_404_is_unavailable(monkeypatch):
    intigriti_api.forget_scheme(PAT)
    monkeypatch.setattr(intigriti_api, "_requests_module", lambda: _client([_Response(404)]))
    with pytest.raises(IntigritiUnavailable):
        fetch_program("acme", PAT)


def test_no_token_means_no_request(monkeypatch):
    seen = []
    monkeypatch.setattr(intigriti_api, "_requests_module", lambda: _client([], seen))
    with pytest.raises(IntigritiCredentialsRejected):
        fetch_program("acme", "   ")
    assert seen == []


def test_the_scope_cache_answers_a_burst_with_one_lookup(monkeypatch):
    intigriti_api.forget_scheme(PAT)
    intigriti_api.CACHE.clear()
    seen = []
    monkeypatch.setattr(
        intigriti_api, "_requests_module",
        lambda: _client([_Response(200, fixture("program_detail.json"))], seen),
    )
    first = fetch_program_scope("acme", PAT)
    second = fetch_program_scope("acme", PAT)
    assert first is second
    assert len(seen) == 1
    intigriti_api.CACHE.clear()


def test_the_live_ip_range_type_name_is_a_matchable_cidr():
    """The API sends "IpRange"; the published table writes "IP range".

    The type is read by name, so the spelling the API actually uses has to be
    one the table knows: an IP range read as unmatchable is a refusal of a
    target that is in scope.
    """
    program = parse_program(
        {
            "id": "guid",
            "handle": "acme",
            "name": "Acme",
            "domains": {
                "id": "d1",
                "content": [
                    {"id": "1", "endpoint": "203.0.113.0/24", "type": {"id": 4, "value": "IpRange"}},
                    {"id": "2", "endpoint": "https://acme.example", "type": {"id": 1, "value": "Url"}},
                ],
            },
        }
    )
    assets, excluded, details, other, counts = assets_of(program)
    assert other == {}
    assert counts["matchable"] == 2
    assert any(asset.kind == "cidr" for asset in assets)
