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
    """Every test starts with empty rate limiters, a writable work dir and a
    private access state file, so no test reads or writes the real one."""
    monkeypatch.setenv("ARSENAL_RATE_LIMIT_PER_MINUTE", "100")
    monkeypatch.setenv("ARSENAL_WORK_DIR", str(tmp_path / "work"))
    monkeypatch.setenv("ARSENAL_STATE_PATH", str(tmp_path / "access_state.json"))
    for name in (
        "ARSENAL_STATE_URL",
        "ARSENAL_STATE_TOKEN",
        "ARSENAL_STATE_PREFIX",
        "UPSTASH_REDIS_REST_URL",
        "UPSTASH_REDIS_REST_TOKEN",
        "KV_REST_API_URL",
        "KV_REST_API_TOKEN",
        "ARSENAL_ADMIN_SECRET",
    ):
        monkeypatch.delenv(name, raising=False)
    from engine import hackerone_api, security

    security.LIMITER.reset()
    security.FORM_LIMITER.reset()
    # The HackerOne lookups cache per account and per program, and the program
    # records the card reads are remembered for the gate. Both are process-wide,
    # so one test could otherwise answer for another test's program.
    hackerone_api.CACHE.clear()
    hackerone_api._LIST_ATTRIBUTES.clear()
    yield
    security.LIMITER.reset()
    security.FORM_LIMITER.reset()
    hackerone_api.CACHE.clear()
    hackerone_api._LIST_ATTRIBUTES.clear()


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



ADMIN_SECRET = "admin-secret-0123456789abcdefghijklmnop"


@pytest.fixture
def access(tmp_path, key_store):
    """The access layer over a private state file and the test key store."""
    from engine.access import AccessControl, FileStateStore
    from engine.plans import PlanCatalogue

    store = FileStateStore(str(tmp_path / "access_state.json"))
    return AccessControl(
        plans=PlanCatalogue(base_dir=BASE_DIR),
        store_factory=lambda: store,
        key_store_factory=lambda: key_store,
        base_dir=BASE_DIR,
    )


@pytest.fixture
def admin_secret(monkeypatch):
    monkeypatch.setenv("ARSENAL_ADMIN_SECRET", ADMIN_SECRET)
    return ADMIN_SECRET


@pytest.fixture
def admin_headers(admin_secret):
    return {"X-Arsenal-Admin": admin_secret}


@pytest.fixture
def access_client(client, access):
    """A client whose routes use the test access layer."""
    from app import app

    previous = app.config.get("ARSENAL_ACCESS")
    app.config["ARSENAL_ACCESS"] = access
    try:
        yield client
    finally:
        if previous is None:
            app.config.pop("ARSENAL_ACCESS", None)
        else:
            app.config["ARSENAL_ACCESS"] = previous
