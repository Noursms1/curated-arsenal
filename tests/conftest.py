# -*- coding: utf-8 -*-
"""Shared fixtures: an app client with a stored test engagement and a test key."""
from __future__ import annotations

import json
import os
import sys

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

TEST_KEY = "test-key-0123456789abcdefghijklmnop"
REVOKED_KEY = "revoked-key-0123456789abcdefghij"
PROGRAM = "test-program"
SCOPE_HOST = "in-scope.test"
WILDCARD_ZONE = "wild.test"


def engagement_record(program=PROGRAM, rate=50):
    return {
        "program": program,
        "program_name": "Test Program",
        "program_url": "https://hackerone.com/%s" % program,
        "source": "manual",
        "stored_at": "2026-12-15T12:00:00.000Z",
        "rate_limit_per_minute": rate,
        "assets": [
            {"type": "exact", "value": SCOPE_HOST},
            {"type": "wildcard", "value": "*.%s" % WILDCARD_ZONE},
            {"type": "cidr", "value": "192.0.2.0/24"},
        ],
        "out_of_scope": [{"type": "exact", "value": "blocked.%s" % WILDCARD_ZONE}],
    }


@pytest.fixture(autouse=True)
def clean_env(monkeypatch, tmp_path):
    """Every test starts with an empty rate limiter and a writable work dir."""
    monkeypatch.setenv("ARSENAL_RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv("ARSENAL_WORK_DIR", str(tmp_path / "work"))
    from engine import security

    security.LIMITER.reset()
    yield
    security.LIMITER.reset()


@pytest.fixture
def keys_file(tmp_path):
    from engine.keys import hash_key

    payload = {
        "version": 1,
        "keys": [
            {
                "label": "test-caller",
                "sha256": hash_key(TEST_KEY),
                "created_at": "2026-12-15T12:00:00.000Z",
                "revoked": False,
            },
            {
                "label": "retired-caller",
                "sha256": hash_key(REVOKED_KEY),
                "created_at": "2026-12-15T12:00:00.000Z",
                "revoked": True,
            },
        ],
    }
    path = tmp_path / "api_keys.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return str(path)


@pytest.fixture
def key_store(keys_file):
    from engine.keys import KeyStore

    return KeyStore(keys_file)


@pytest.fixture
def engagements_dir(tmp_path):
    directory = tmp_path / "engagements"
    directory.mkdir()
    (directory / ("%s.json" % PROGRAM)).write_text(
        json.dumps(engagement_record()), encoding="utf-8"
    )
    return str(directory)


@pytest.fixture
def store(engagements_dir):
    from engine.engagements import EngagementStore

    return EngagementStore(engagements_dir)


@pytest.fixture
def client(engagements_dir, key_store):
    from app import app
    from engine.engagements import EngagementStore

    app.config["ARSENAL_ENGAGEMENT_STORE"] = EngagementStore(engagements_dir)
    app.config["ARSENAL_KEY_STORE"] = key_store
    app.config["TESTING"] = True
    with app.test_client() as test_client:
        yield test_client


@pytest.fixture
def auth():
    return {"X-Arsenal-Key": TEST_KEY}


@pytest.fixture
def registry():
    from app import REGISTRY

    REGISTRY.reload()
    return REGISTRY
