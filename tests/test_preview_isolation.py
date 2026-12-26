# -*- coding: utf-8 -*-
"""A preview deployment reads a store of its own, and says in its face that it is a preview.

A Vercel preview inherits production's environment variables, so a preview of the admin
page would otherwise list production's callers and change production on every click.
Deployment Protection is a layer above that separation; it is not the separation, and it
is a dashboard setting this repository cannot read or set. These tests hold the part that
is code:

* a deployment that is not production gets a document name of its own, derived from the
  configured one and never equal to it, for the Redis prefix and for a file path;
* nothing in that store can read or write the production document;
* the preview's store is filled with the fabricated records in data/preview/fixtures.json,
  once, and only when it is empty;
* the page carries a visible PREVIEW band, and a production page does not;
* no production key authenticates on a preview, because the committed key file is replaced
  by an empty one there.
"""
from __future__ import annotations

import json
import os

import pytest

from conftest import ADMIN_SECRET, BASE_DIR


@pytest.fixture
def preview_env(monkeypatch, tmp_path):
    """A deployment shaped like a Vercel preview: the production variables, plus VERCEL_ENV."""
    production_state = tmp_path / "production" / "state.json"
    production_state.parent.mkdir()
    monkeypatch.setenv("ARSENAL_STATE_PATH", str(production_state))
    monkeypatch.setenv("VERCEL_ENV", "preview")
    monkeypatch.delenv("ARSENAL_ENV", raising=False)
    return production_state


@pytest.fixture
def preview_access(monkeypatch):
    """An access layer built the way the app builds one, in the preview's environment."""
    from engine.access import AccessControl

    return AccessControl(base_dir=BASE_DIR)


# ---------------------------------------------------------------- the document name
def test_a_preview_gets_a_document_of_its_own(preview_env):
    from engine import access

    store = access.state_store_from_env()
    assert store.path != str(preview_env)
    assert store.path.endswith("state.preview.json")


def test_a_preview_redis_prefix_is_its_own_too(monkeypatch):
    from engine import access

    monkeypatch.delenv("ARSENAL_STATE_PATH", raising=False)
    monkeypatch.setenv("ARSENAL_STATE_URL", "https://redis.example.test")
    monkeypatch.setenv("ARSENAL_STATE_TOKEN", "token")
    monkeypatch.setenv("VERCEL_ENV", "preview")
    preview = access.state_store_from_env()
    monkeypatch.setenv("VERCEL_ENV", "production")
    production = access.state_store_from_env()
    assert preview.prefix != production.prefix
    assert preview.prefix.endswith(":preview")


def test_production_keeps_the_document_it_is_configured_with(monkeypatch, tmp_path):
    from engine import access

    target = tmp_path / "state.json"
    monkeypatch.setenv("ARSENAL_STATE_PATH", str(target))
    monkeypatch.setenv("VERCEL_ENV", "production")
    assert access.state_store_from_env().path == str(target)


def test_a_local_run_is_not_renamed(monkeypatch, tmp_path):
    """Nothing set means a developer's machine, which already has its own file."""
    from engine import access

    target = tmp_path / "state.json"
    monkeypatch.setenv("ARSENAL_STATE_PATH", str(target))
    monkeypatch.delenv("VERCEL_ENV", raising=False)
    monkeypatch.delenv("ARSENAL_ENV", raising=False)
    assert access.state_store_from_env().path == str(target)


def test_an_explicit_environment_beats_the_platforms(monkeypatch, tmp_path):
    from engine import access, environment

    target = tmp_path / "state.json"
    monkeypatch.setenv("ARSENAL_STATE_PATH", str(target))
    monkeypatch.setenv("VERCEL_ENV", "production")
    monkeypatch.setenv("ARSENAL_ENV", "preview")
    assert environment.environment() == "preview"
    assert access.state_store_from_env().path != str(target)


# ---------------------------------------------------------------- the separation itself
def test_a_preview_cannot_write_the_production_document(preview_env, preview_access):
    """The write lands in the preview's document, and production's file is not created."""
    request = preview_access.submit_request("Ada Lovelace", "ada@example.test",
                                            "recon on domains I own")
    # submit_request hands the stored record back as well, so the caller can announce it;
    # the answer the public form receives is still exactly {"received": True}.
    assert request["received"] is True
    assert not preview_env.exists(), "the preview wrote the production document"
    preview = preview_env.parent / "state.preview.json"
    assert preview.exists()
    assert "Ada Lovelace" in preview.read_text(encoding="utf-8")


def test_a_preview_cannot_read_the_production_document(preview_env):
    """A marker in production's file is invisible to the preview."""
    from engine import access

    preview_env.write_text(json.dumps({
        "version": 4, "callers": [], "requests": [],
        "revoked_digests": [], "deletions": [], "events": [],
        "marker": "production-only",
    }), encoding="utf-8")
    store = access.state_store_from_env()
    assert store.load_doc() is None, "the preview read production's document"


def test_no_production_key_authenticates_on_a_preview(monkeypatch, preview_env):
    from engine.access import AccessControl

    monkeypatch.setenv("VERCEL_ENV", "preview")
    preview = AccessControl(base_dir=BASE_DIR)
    assert preview.baseline_entries() == []
    committed = json.load(open(os.path.join(BASE_DIR, "config", "api_keys.json"),
                               encoding="utf-8"))
    assert committed["keys"], "the committed key file is empty, so this proves nothing"
    production = AccessControl(base_dir=BASE_DIR, baseline_path=os.path.join(
        BASE_DIR, "config", "api_keys.json"))
    assert production.baseline_entries(), "production reads the committed key file"


# ---------------------------------------------------------------- the fabricated records
def test_the_preview_is_seeded_once(preview_env, monkeypatch):
    from engine import preview_data

    assert preview_data.ensure_seeded() is True
    assert preview_data.ensure_seeded() is False, "a second call seeded again"


def test_production_never_seeds_itself(monkeypatch, tmp_path):
    from engine import preview_data

    target = tmp_path / "state.json"
    monkeypatch.setenv("ARSENAL_STATE_PATH", str(target))
    monkeypatch.setenv("VERCEL_ENV", "production")
    assert preview_data.ensure_seeded() is False
    assert not target.exists(), "production wrote fixtures into its own store"


def test_the_preview_page_shows_the_fabricated_records(preview_env, client, admin_secret,
                                                       monkeypatch):
    """The page a preview serves: the band, the fixture callers, and no production row."""
    from app import app
    from engine import preview_data
    from engine.access import AccessControl

    access_layer = AccessControl(base_dir=BASE_DIR)
    previous = app.config.get("ARSENAL_ACCESS")
    app.config["ARSENAL_ACCESS"] = access_layer
    try:
        page = client.get("/admin").get_data(as_text=True)
        assert "admin-preview-band" in page
        assert "PREVIEW" in page
        assert "Every caller, request and record on it is made up" in page

        headers = {"X-Arsenal-Admin": ADMIN_SECRET}
        callers = client.get("/api/admin/callers", headers=headers).get_json()["result"]
        labels = sorted(row["label"] for row in callers["callers"])
        expected = sorted(row["label"] for row in preview_data.fixtures()["state"]["callers"])
        assert labels == expected
        committed = json.load(open(os.path.join(BASE_DIR, "config", "api_keys.json"),
                                   encoding="utf-8"))
        for entry in committed["keys"]:
            assert entry["label"] not in labels, "a production caller is on the preview"

        requests = client.get("/api/admin/requests", headers=headers).get_json()["result"]
        assert [row["name"] for row in requests["requests"] if row["status"] == "pending"] \
            == ["Dina Fouad"]
        assert not preview_env.exists(), "the preview wrote production's document"
    finally:
        if previous is None:
            app.config.pop("ARSENAL_ACCESS", None)
        else:
            app.config["ARSENAL_ACCESS"] = previous


def test_a_production_page_carries_no_band(monkeypatch, tmp_path, client):
    monkeypatch.setenv("VERCEL_ENV", "production")
    page = client.get("/admin").get_data(as_text=True)
    assert "admin-preview-band" not in page
