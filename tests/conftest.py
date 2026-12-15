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
    """Every test starts with a configured key and an empty rate limiter."""
    monkeypatch.setenv("ARSENAL_API_KEY", TEST_KEY)
    monkeypatch.setenv("ARSENAL_RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv("ARSENAL_WORK_DIR", str(tmp_path / "work"))
    monkeypatch.delenv("HACKERONE_API_TOKEN", raising=False)
    monkeypatch.delenv("HACKERONE_API_USERNAME", raising=False)
    monkeypatch.delenv("HACKERONE_API_TOKEN_FILE", raising=False)
    from engine import security

    security.LIMITER.reset()
    yield
    security.LIMITER.reset()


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
def client(engagements_dir):
    from app import app
    from engine.engagements import EngagementStore

    app.config["ARSENAL_ENGAGEMENT_STORE"] = EngagementStore(engagements_dir)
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
