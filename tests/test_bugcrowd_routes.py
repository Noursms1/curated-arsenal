# -*- coding: utf-8 -*-
"""The Bugcrowd routes: an engagement's scope and brief, its submissions, and the taxonomy.

Every test here is a real request through the app, not a call into the engine: the
routes are the part that decides which platform's credentials are read, which
refusal a platform error becomes, and what the panel is allowed to see. A route
whose refusal is not exercised is a route whose refusal is a guess, so each one
below has at least one.

The five routes, and what each has to get right:

  * the engagement list - a token that is not a token is refused, and the token
    never reaches the body;
  * one engagement - the scope, the brief, the gate and the rate a run would run
    under, and a 404 for an engagement this account cannot see;
  * the submissions list - the platform's own filters, and a rate limit surfacing
    as a rate limit rather than as a bad token;
  * one submission - the VRT entry and the severity the platform holds for it;
  * the taxonomy - no token needed, because it is published, and an id the
    taxonomy does not carry comes back as unresolved rather than as an entry.
"""
from __future__ import annotations

import json

import pytest

from engine import bugcrowd_api

TOKEN = "Token fixture123:fixture456"
CREDENTIALS = {"X-Bugcrowd-Token": TOKEN, "X-Bugcrowd-Platform": "us"}

ENGAGEMENT = {
    "id": "9ce03279-5d67-43fb-baa0-1f436a1eafc1",
    "attributes": {
        "code": "fixture", "name": "Fixture Engagement", "state": "in_progress",
        "engagement_type": "Bug Bounty", "industry": "Software", "safe_harbor_status": "full",
        "is_demo": True,
    },
}

SCOPE = {
    "engagement_id": "9ce03279-5d67-43fb-baa0-1f436a1eafc1",
    "vrt_version": "1.19",
    "last_updated_at": "2026-12-01T09:00:00Z",
    "in_scope": [
        {"id": "t1", "type": "website", "value": "fixture.test", "description": "the app",
         "target_group_name": "Core", "categories": ["Website Testing"]},
        {"id": "t2", "type": "api", "value": "https://api.fixture.test/v1",
         "target_group_name": "Core"},
        {"id": "t3", "type": "android", "value": "com.fixture.test", "target_group_name": "Mobile"},
    ],
    "out_of_scope": [{"type": "website", "value": "legacy.fixture.test", "reason": "decommissioned"}],
    "vrt_exclusions": [
        {"id": "x1",
         "vrt_ids": [{"id": "server_security_misconfiguration.lack_of_security_headers",
                      "version": "1.19"}],
         "exclusion_type": "conditional", "all_targets": True, "notes": "unless chained"},
    ],
}

BRIEF = {
    "version_id": "b1", "published_at": "2026-12-01T09:00:00Z", "name": "Fixture Engagement",
    "safe_harbor_status": "full", "collaboration_enabled": False,
    "description": ("Testing is allowed on the targets listed in the scope. Please keep automated "
                    "tooling under 5 requests per second and stop if the site slows down."),
    "targets_overview": "fixture.test", "additional_information": "Report through Bugcrowd only.",
    "disclosure": {"coordinated_disclosure": True},
    "reward_range": {"p1": {"min_cents": 100000, "max_cents": 500000}},
}


def _listing():
    return {
        "count": 1,
        "engagements": [ENGAGEMENT],
        "pagination": {"offset": 0, "limit": 0, "total_count": 1, "has_more": False},
        "states": {"in_progress": 1},
        "types": {"Bug Bounty": 1},
    }


def _bundle(monkeypatch):
    """The three calls one engagement needs, answered from the fixtures above."""
    monkeypatch.setattr(bugcrowd_api, "fetch_engagements",
                        lambda token, **kwargs: _listing())
    monkeypatch.setattr(
        bugcrowd_api, "fetch_engagement",
        lambda engagement_id, token, **kwargs: bugcrowd_api.parse_engagement(ENGAGEMENT))
    monkeypatch.setattr(
        bugcrowd_api, "fetch_scope",
        lambda engagement_id, token, **kwargs: bugcrowd_api.parse_scope(SCOPE))
    monkeypatch.setattr(
        bugcrowd_api, "fetch_brief",
        lambda engagement_id, token, **kwargs: bugcrowd_api.parse_brief(BRIEF))


# ------------------------------------------------------------- the list
def test_the_engagement_list_comes_back_with_the_platform(client, auth, monkeypatch):
    monkeypatch.setattr(bugcrowd_api, "fetch_engagements", lambda token, **kwargs: _listing())
    response = client.get("/api/bugcrowd/engagements", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["count"] == 1
    assert result["engagements"][0]["attributes"]["code"] == "fixture"
    assert result["platform"] == "us"
    assert TOKEN not in response.get_data(as_text=True)


def test_a_route_without_a_token_says_which_header_to_send(client, auth):
    response = client.get("/api/bugcrowd/engagements", headers=auth)
    assert response.status_code == 400
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "bugcrowd_credentials_required"
    assert "X-Bugcrowd-Token" in payload["error"]["message"]


def test_a_token_that_is_not_a_token_is_refused_and_never_echoed(client, auth):
    """`Bearer <token>` is a different header, and the client refuses it rather than rewriting it."""
    headers = dict(auth, **{"X-Bugcrowd-Token": "Bearer not-the-right-scheme"})
    response = client.get("/api/bugcrowd/engagements", headers=headers)
    assert response.status_code == 502
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "bugcrowd_credentials_rejected"
    assert "Bearer" in payload["error"]["message"]
    assert "not-the-right-scheme" not in payload["error"]["message"]


def test_a_rejected_token_is_a_502_and_never_echoed(client, auth, monkeypatch):
    def refuse(token, **kwargs):
        raise bugcrowd_api.BugcrowdCredentialsRejected(
            "GET /v1/engagements answered 401 (invalid_token)")

    monkeypatch.setattr(bugcrowd_api, "fetch_engagements", refuse)
    response = client.get("/api/bugcrowd/engagements", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 502
    assert response.get_json()["error"]["detail"]["reason"] == "bugcrowd_credentials_rejected"
    assert TOKEN not in response.get_data(as_text=True)


# --------------------------------------------------------- one engagement
def test_one_engagement_shows_scope_brief_and_what_they_enforce(client, auth, monkeypatch):
    _bundle(monkeypatch)
    response = client.get("/api/bugcrowd/engagements/fixture?handle=fixture-researcher",
                          headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 200
    result = response.get_json()["result"]

    assert result["engagement"]["code"] == "fixture"
    assert result["scope"]["vrt_version"] == "1.19"
    assert result["scope"]["counts"]["in_scope"] == 3
    assert result["scope"]["counts"]["out_of_scope"] == 1
    assert result["scope"]["counts"]["vrt_exclusions"] == 1
    # A package id is not a host: it is counted, not matched.
    assert result["scope"]["unmatchable"] == {"android": 1}
    assert "api.fixture.test" in result["scope"]["matchable"]
    assert result["scope"]["vrt_version_note"]["state"] == "same"

    assert result["brief"]["version_id"] == "b1"
    assert result["brief"]["safe_harbor_status"] == "full"

    enforcement = result["enforcement"]
    # With no attestation the gate is blocked on the platform's own question, which
    # is the truthful card: the panel shows what a run would have to answer first.
    assert enforcement["gate"]["status"] == "blocked"
    assert enforcement["gate"]["reason"] == "bugcrowd_attestation_required"
    assert [item["id"] for item in enforcement["questions"]] == [
        "human_reviewed", "ai_used", "confidentiality_kept"]
    # The brief's own rate is the rate, and it is quoted as the brief's.
    assert enforcement["rate"]["per_second"] == 5
    assert enforcement["rate"]["source"] == "profile"
    assert "5 requests per second" in (enforcement["rate"]["quote"] or "")
    # The stop condition travels as numbers a runner reads, not as prose.
    stop = enforcement["stop_conditions"]
    assert stop["stop_conditions"][0]["id"] == "degradation"
    assert stop["rate"]["per_host_per_minute"] == 300
    assert "immediately suspend" in stop["quote"]


def test_an_engagement_this_account_cannot_see_is_a_404(client, auth, monkeypatch):
    monkeypatch.setattr(bugcrowd_api, "fetch_engagements", lambda token, **kwargs: _listing())
    response = client.get("/api/bugcrowd/engagements/someone-elses-program",
                          headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 404
    payload = response.get_json()
    assert payload["error"]["detail"]["reason"] == "bugcrowd_engagement_not_found"
    assert "someone-elses-program" in payload["error"]["message"]


def test_an_engagement_with_no_published_scope_says_so(client, auth, monkeypatch):
    _bundle(monkeypatch)

    def no_scope(engagement_id, token, **kwargs):
        raise bugcrowd_api.BugcrowdNotFound(
            "GET /v1/engagements/x/scope answered 404 (scope_not_published: the engagement has no "
            "published scope yet)")

    monkeypatch.setattr(bugcrowd_api, "fetch_scope", no_scope)
    response = client.get("/api/bugcrowd/engagements/fixture", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 404
    assert response.get_json()["error"]["detail"]["reason"] == "bugcrowd_not_found"


# ------------------------------------------------------------ submissions
def test_the_submission_list_passes_the_platforms_own_filters(client, auth, monkeypatch):
    seen = {}

    def listing(token, **kwargs):
        seen.update(kwargs)
        return {"count": 1, "submissions": [{"id": "s1", "title": "IDOR", "state": "triaged",
                                             "severity": "p3_moderate"}],
                "pagination": {"offset": 0, "limit": 20, "total_count": 1, "has_more": False}}

    monkeypatch.setattr(bugcrowd_api, "fetch_submissions", listing)
    response = client.get("/api/bugcrowd/submissions?state=triaged&severity=p3_moderate",
                          headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["count"] == 1
    # The platform's own value, under a name that says whose it is: `severity` is
    # rewritten into this app's vocabulary, and `p3_moderate` would become "unknown".
    assert result["submissions"][0]["platform_severity"] == "p3_moderate"
    assert result["submissions"][0]["priority"] == 3
    assert "severity" not in result["submissions"][0]
    assert seen["state"] == "triaged" and seen["severity"] == "p3_moderate"


def test_a_rate_limit_surfaces_as_a_rate_limit(client, auth, monkeypatch):
    def limited(token, **kwargs):
        raise bugcrowd_api.BugcrowdRateLimited(
            "GET /v1/submissions answered 429. The documented limits are 60 reads and 20 writes a "
            "minute per token", retry_after=30)

    monkeypatch.setattr(bugcrowd_api, "fetch_submissions", limited)
    response = client.get("/api/bugcrowd/submissions", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 429
    detail = response.get_json()["error"]["detail"]
    assert detail["reason"] == "bugcrowd_rate_limited"
    assert detail["retry_after"] == 30


def test_a_non_numeric_limit_is_refused_before_the_platform_is_called(client, auth, monkeypatch):
    def should_not_be_called(token, **kwargs):
        raise AssertionError("the platform was called with a limit that is not a number")

    monkeypatch.setattr(bugcrowd_api, "fetch_submissions", should_not_be_called)
    response = client.get("/api/bugcrowd/submissions?limit=lots", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 400
    assert response.get_json()["error"]["detail"]["reason"] == "invalid_limit"


def test_one_submission_carries_the_vrt_entry_the_platform_holds(client, auth, monkeypatch):
    monkeypatch.setattr(
        bugcrowd_api, "fetch_submission",
        lambda submission_id, token, **kwargs: {
            "id": submission_id, "engagement_id": "e1", "target_id": "t2", "title": "IDOR",
            "severity": "p3_moderate", "vrt_id": "broken_access_control.idor",
            "state": "triaged", "draft": False, "submitted_at": "2026-12-02T10:00:00Z",
            "last_activity_at": "2026-12-03T10:00:00Z", "needs_action": False,
            "validation_messages": [], "activities": [],
        })
    response = client.get("/api/bugcrowd/submissions/s1", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["vrt_id"] == "broken_access_control.idor"
    assert result["platform_severity"] == "p3_moderate"
    assert result["priority"] == 3
    assert result["target_id"] == "t2"


def test_a_submission_that_is_not_this_accounts_is_a_404(client, auth, monkeypatch):
    def missing(submission_id, token, **kwargs):
        raise bugcrowd_api.BugcrowdNotFound(
            "GET /v1/submissions/s9 answered 404 (submission_not_found: the submission does not "
            "exist or is not this account's)")

    monkeypatch.setattr(bugcrowd_api, "fetch_submission", missing)
    response = client.get("/api/bugcrowd/submissions/s9", headers=dict(auth, **CREDENTIALS))
    assert response.status_code == 404
    assert response.get_json()["error"]["detail"]["reason"] == "bugcrowd_not_found"


# --------------------------------------------------------------- the taxonomy
def test_the_taxonomy_is_public_and_counted_from_the_file(client, auth):
    response = client.get("/api/bugcrowd/vrt")
    assert response.status_code == 200
    result = response.get_json()["result"]
    assert result["counts"]["categories"] == 37
    assert result["counts"]["leaf_entries"] == 437
    assert result["counts"]["leaf_priority_counts"]["null"] == 86
    assert result["class_map"]["taxonomy_version"] == "1.19.1"
    # Ten of the twelve classes map; two are refused on purpose.
    states = [row["state"] for row in result["class_map"]["classes"].values()]
    assert states.count("unmapped") == 2


def test_the_taxonomy_answers_a_search_and_an_id_it_does_not_carry(client):
    found = client.get("/api/bugcrowd/vrt?q=open redirect").get_json()["result"]
    assert found["search"], "a search for open redirect must return entries"
    assert found["search"][0]["leaf"] is True

    missing = client.get("/api/bugcrowd/vrt?id=not_a_real_entry").get_json()["result"]
    assert missing["entry"] is None
    assert missing["resolution"]["found"] is False

    resolved = client.get(
        "/api/bugcrowd/vrt?id=broken_access_control.idor").get_json()["result"]
    assert resolved["entry"]["vrt_id"] == "broken_access_control.idor"
    assert resolved["entry"]["priority_state"] == "varies"
