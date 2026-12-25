"""`GET /api/health` answers counts, and this is the test that keeps it there.

The endpoint used to publish the active keys' labels and the engagement program
handles and URLs, under a docstring that promised "no key, no hash, no scope
values". Nobody noticed because nothing checked the shape of the answer: a
summary method grew a field and the public endpoint grew with it.

Two things are asserted, and the first is the one that survives a new field:

1. the response carries exactly the allowed key set, at every level, so adding a
   field to a summary method cannot reach the public endpoint by accident;
2. none of the names a deployment holds appears in the raw body - a key label, a
   program handle, a program's display name or URL - checked against a store
   built with values chosen to be unmistakable.
"""

from __future__ import annotations

import json

import pytest


LABEL = "zz-distinctive-key-label-4f1a"
PROGRAM = "zz-distinctive-program-4f1a"
PROGRAM_NAME = "ZZ Distinctive Program Name"
PROGRAM_URL = "https://hackerone.com/zz-distinctive-program-4f1a"

ALLOWED_RESULT = {"config", "access", "registry", "tool_timeout_seconds"}
ALLOWED_CONFIG = {"auth_configured", "api_keys", "rate_limit_per_minute", "costly",
                  "engagements"}
ALLOWED_API_KEYS = {"configured", "key_count", "active_count", "revoked_count", "load_error"}
ALLOWED_ENGAGEMENTS = {"engagement_count", "configured"}
ALLOWED_ACCESS = {"access_requests"}
ALLOWED_REQUESTS = {"pending", "approved", "rejected"}
ALLOWED_COSTLY = {"daily_quota", "max_concurrency", "lease_seconds"}
ALLOWED_REGISTRY = {"canonical_count", "deprecated_count", "group_count", "tool_count"}


@pytest.fixture
def distinctive_client(client, tmp_path):
    """The app, with a key store and an engagement store built to be recognisable."""
    from app import app
    from engine.engagements import EngagementStore
    from engine.keys import KeyStore, hash_key

    keys_file = tmp_path / "api_keys.json"
    keys_file.write_text(json.dumps({
        "version": 1,
        "keys": [
            {"label": LABEL, "sha256": hash_key("distinctive-key-0123456789abcdef"),
             "created_at": "2026-12-26T00:00:00.000Z", "revoked": False},
        ],
    }), encoding="utf-8")

    engagements = tmp_path / "distinctive-engagements"
    engagements.mkdir()
    (engagements / ("%s.json" % PROGRAM)).write_text(json.dumps({
        "program": PROGRAM,
        "program_name": PROGRAM_NAME,
        "program_url": PROGRAM_URL,
        "source": "manual",
        "stored_at": "2026-12-26T00:00:00.000Z",
        "rate_limit_per_minute": 5,
        "assets": [{"type": "exact", "value": "in-scope.distinctive.test"}],
        "out_of_scope": [],
    }), encoding="utf-8")

    previous_keys = app.config.get("ARSENAL_KEY_STORE")
    previous_engagements = app.config.get("ARSENAL_ENGAGEMENT_STORE")
    app.config["ARSENAL_KEY_STORE"] = KeyStore(str(keys_file))
    app.config["ARSENAL_ENGAGEMENT_STORE"] = EngagementStore(str(engagements))
    try:
        yield client
    finally:
        app.config["ARSENAL_KEY_STORE"] = previous_keys
        app.config["ARSENAL_ENGAGEMENT_STORE"] = previous_engagements


def test_health_answers_the_allowed_key_set_and_nothing_else(distinctive_client):
    response = distinctive_client.get("/api/health")
    assert response.status_code == 200, response.get_data(as_text=True)
    result = response.get_json()["result"]

    assert set(result) == ALLOWED_RESULT
    assert set(result["config"]) == ALLOWED_CONFIG
    assert set(result["config"]["api_keys"]) == ALLOWED_API_KEYS
    assert set(result["config"]["engagements"]) == ALLOWED_ENGAGEMENTS
    assert set(result["config"]["costly"]) == ALLOWED_COSTLY
    assert set(result["access"]) == ALLOWED_ACCESS
    assert set(result["access"]["access_requests"]) == ALLOWED_REQUESTS
    assert set(result["registry"]) == ALLOWED_REGISTRY


def test_health_names_no_key_and_no_program(distinctive_client):
    response = distinctive_client.get("/api/health")
    body = response.get_data(as_text=True)
    for name in (LABEL, PROGRAM, PROGRAM_NAME, PROGRAM_URL, "in-scope.distinctive.test"):
        assert name not in body, "the public health endpoint published %r" % name
    # And the shape it answers in is counts: the one key is counted, not named.
    result = response.get_json()["result"]
    assert result["config"]["api_keys"]["active_count"] == 1
    assert result["config"]["engagements"]["engagement_count"] == 1
    assert "labels" not in result["config"]["api_keys"]
    assert "programs" not in result["config"]["engagements"]


def test_health_does_not_name_the_state_store(distinctive_client):
    body = distinctive_client.get("/api/health").get_data(as_text=True).lower()
    for store_name in ('"state_store"', '"redis"', '"file"'):
        assert store_name not in body, "the public health endpoint published the store: %s" % store_name
