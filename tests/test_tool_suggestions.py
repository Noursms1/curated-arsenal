# -*- coding: utf-8 -*-
"""The suggestion panel: what fits a target, and what the gate would refuse.

Two things are tested here, and they are different questions:

  * the ranking (engine.scan_planner) decides which tools fit a target, from the
    target's own type and from the program's asset types;
  * the verdict (app.api_tool_suggestions) says whether the run gate would let
    each one run. It has to be the gate's own answer, so the panel can never
    offer a run that then comes back 403, and it has to be free: a preview must
    not spend the rate limit the run needs.
"""
from __future__ import annotations

import json
import os

import pytest

from engine import scan_planner
from engine.scope import parse_assets

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCOPE_HOST = "in-scope.test"
OUT_OF_SCOPE = "elsewhere.test"

POLICY_FORBIDS_AUTOMATION = (
    "Please read this before you start. DO NOT use automated tools or scanners. "
    "Reports produced that way will be closed as N/A."
)


def tools():
    with open(os.path.join(BASE_DIR, "data", "tools.json"), encoding="utf-8") as handle:
        return json.load(handle)["tools"]


class FakeScope:
    """What engine.hackerone_api returns, in the shape the gate reads."""

    def __init__(self, assets, policy="", other=None):
        self.assets = parse_assets(assets)
        self.out_of_scope = []
        self.policy = policy
        self.instructions = []
        self.other_assets = dict(other or {})
        self.fetched_at = "2026-12-17T00:00:00.000Z"

    def detail_for(self, label):
        return {}


def fake_lookup(scope):
    def lookup(program):
        return scope

    return lookup


# -- the ranking ------------------------------------------------------------
def test_the_target_type_comes_from_the_smart_scan_detector():
    for target in ("https://a.test/x", "a.test", "192.0.2.7", "2001:db8::1"):
        assert scan_planner.classify_target(target) == scan_planner.detect_target_type(target)
    assert scan_planner.classify_target("/tmp/app.apk") == "file"
    assert scan_planner.classify_target("./build/app.ipa") == "file"
    assert scan_planner.classify_target("not a target") == "unknown"


def test_every_suggestion_says_why_in_its_own_words():
    plan = scan_planner.suggest_tools("in-scope.test", tools())
    assert plan["detected_type"] == "domain"
    assert plan["candidates"], "a domain target should have candidates"
    for item in plan["candidates"]:
        assert item["reason"].startswith("domain target: "), item["reason"]
        assert len(item["reason"]) > 30
        assert isinstance(item["argv"], list) and item["argv"]
        assert SCOPE_HOST in item["argv"][0], item["argv"]
    ids = [item["tool"]["id"] for item in plan["candidates"]]
    assert len(ids) == len(set(ids))


def test_an_apk_path_offers_the_static_build_tools():
    plan = scan_planner.suggest_tools("/tmp/app.apk", tools())
    assert plan["detected_type"] == "file"
    groups = {item["tool"]["function_group"] for item in plan["candidates"]}
    assert groups <= {"build_audit", "malware_analysis"}, groups
    assert "build_audit" in groups
    build = [item for item in plan["candidates"] if item["tool"]["function_group"] == "build_audit"]
    assert build[0]["argv"] == ["/tmp/app.apk"]
    assert build[0]["reason"].startswith("local file: ")


def test_program_asset_types_surface_the_tool_that_could_read_them():
    plan = scan_planner.suggest_tools("example.com", tools(), ["sourcecode"])
    program_rows = [item for item in plan["candidates"] if item["origin"] == "program"]
    assert [item["tool"]["id"] for item in program_rows] == ["source_tree_audit"]
    assert program_rows[0]["reason"].startswith("the program lists source-code assets")
    assert program_rows[0]["argv"] == []

    apk = scan_planner.suggest_tools("example.com", tools(), ["androidapk"])
    assert "android_manifest_audit" in [item["tool"]["id"] for item in apk["candidates"]]

    store = scan_planner.suggest_tools("example.com", tools(), ["androidplaystore"])
    assert any("store id is not a file" in note for note in store["notes"]), store["notes"]


# -- the verdict ------------------------------------------------------------
def suggestions(client, auth, **body):
    response = client.post("/api/tool_suggestions", json=body, headers=auth)
    assert response.status_code == 200, response.get_json()
    return response.get_json()["result"]


def test_the_panel_needs_the_key(client):
    assert client.post("/api/tool_suggestions", json={"target": SCOPE_HOST}).status_code == 401


def test_with_no_program_nothing_is_runnable(client, auth):
    result = suggestions(client, auth, target=SCOPE_HOST)
    assert result["candidates"], "the ranking still runs without a program"
    assert result["runnable_count"] == 0
    for item in result["candidates"]:
        assert item["runnable"] is False
        assert item["ticked"] is False
        assert "No program is selected" in item["refused_reason"]


def test_an_in_scope_target_is_offered_and_ticked(client, auth):
    result = suggestions(client, auth, target=SCOPE_HOST, program="test-program")
    assert result["runnable_count"] > 0
    for item in result["candidates"]:
        assert item["runnable"] is True
        assert item["ticked"] is True
        assert item["refused_reason"] is None


def test_a_target_out_of_scope_is_refused_with_the_gate_reason(client, auth):
    result = suggestions(client, auth, target=OUT_OF_SCOPE, program="test-program")
    assert result["runnable_count"] == 0
    for item in result["candidates"]:
        assert item["runnable"] is False
        assert "does not match any in-scope asset" in item["refused_reason"]


def test_a_policy_that_forbids_automation_refuses_every_row_and_quotes_it(
    client, auth, monkeypatch
):
    import app as app_module

    scope = FakeScope(
        [{"type": "exact", "value": SCOPE_HOST}],
        policy=POLICY_FORBIDS_AUTOMATION,
    )
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: fake_lookup(scope))
    result = suggestions(
        client, auth, target=SCOPE_HOST, program="test-program", scope_mode="program"
    )
    assert result["policy"]["status"] == "blocked"
    assert "DO NOT use automated tools or scanners" in result["policy"]["sentence"]
    assert result["runnable_count"] == 0
    for item in result["candidates"]:
        assert item["runnable"] is False
        assert "DO NOT use automated tools or scanners" in item["refused_reason"]


def test_an_unreadable_policy_is_refused_rather_than_assumed_allowed(client, auth, monkeypatch):
    import app as app_module

    scope = FakeScope([{"type": "exact", "value": SCOPE_HOST}], policy="")
    monkeypatch.setattr(app_module, "_hackerone_lookup", lambda: fake_lookup(scope))
    result = suggestions(
        client, auth, target=SCOPE_HOST, program="test-program", scope_mode="program"
    )
    assert result["policy"]["status"] == "unknown"
    assert result["runnable_count"] == 0
    assert all("could not be checked" in item["refused_reason"] for item in result["candidates"])


def test_a_preview_does_not_spend_the_rate_limit_the_run_needs(
    client, auth, engagements_dir
):
    """Three previews, then one real run, with a limit of one per minute.

    If the preview took a token the run would come back 429, which is exactly the
    bug this test exists to prevent.
    """
    record = {
        "program": "test-program",
        "program_name": "Test Program",
        "program_url": "https://hackerone.com/test-program",
        "source": "manual",
        "stored_at": "2026-12-15T12:00:00.000Z",
        "rate_limit_per_minute": 1,
        "assets": [{"type": "exact", "value": SCOPE_HOST}],
        "out_of_scope": [],
    }
    with open(os.path.join(engagements_dir, "test-program.json"), "w", encoding="utf-8") as handle:
        json.dump(record, handle)

    for _ in range(3):
        result = suggestions(client, auth, target=SCOPE_HOST, program="test-program")
        assert result["runnable_count"] > 0

    run = client.post(
        "/api/run_tool/http_methods_tester",
        json={"args": [SCOPE_HOST], "program": "test-program"},
        headers=auth,
    )
    assert run.status_code != 429, run.get_json()
    assert run.status_code != 403, run.get_json()
    assert run.get_json()["authorization"]["verification"] == "verified"


def test_a_row_the_panel_offers_is_a_row_the_gate_accepts(client, auth):
    """The invariant the panel rests on: runnable means the run is not refused."""
    result = suggestions(client, auth, target=SCOPE_HOST, program="test-program")
    offered = [item for item in result["candidates"] if item["runnable"]][:2]
    assert offered
    for item in offered:
        run = client.post(
            "/api/run_tool/%s" % item["id"],
            json={"args": item["argv"], "program": "test-program"},
            headers=auth,
        )
        assert run.status_code != 403, (item["id"], run.get_json())


def test_a_refused_row_is_a_run_the_gate_refuses(client, auth):
    result = suggestions(client, auth, target=OUT_OF_SCOPE, program="test-program")
    refused = result["candidates"][0]
    run = client.post(
        "/api/run_tool/%s" % refused["id"],
        json={"args": refused["argv"], "program": "test-program"},
        headers=auth,
    )
    assert run.status_code == 403, run.get_json()
    assert run.get_json()["error"]["detail"]["reason"] == "not_in_scope"


# -- one panel, mounted twice -------------------------------------------------
def test_both_pages_mount_the_same_panel(client):
    for path in ("/", "/tool/crtsh"):
        body = client.get(path).get_data(as_text=True)
        assert "suggest-mount" in body, path
        assert "/static/js/suggestions.js" in body, path


def test_the_panel_is_not_implemented_twice():
    """A placement change, not a second implementation: the markup and the call
    live in the shared module, and neither template may carry its own copy."""
    for name in ("index.html", "tool_detail.html"):
        with open(os.path.join(BASE_DIR, "templates", name), encoding="utf-8") as handle:
            text = handle.read()
        assert "suggest-list" not in text, name
        assert "api/tool_suggestions" not in text, name
        assert "suggest-run" not in text, name
