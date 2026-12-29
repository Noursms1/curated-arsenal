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

import datetime

import json
import os

import pytest

from engine import program_rules, scan_planner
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
    assert groups <= {"build_audit", "malware_analysis", "apk_analysis"}, groups
    assert "build_audit" in groups
    # The reader that opens the container is offered for the container: a local
    # APK is exactly what it reads, and a plan that omitted it would send a hunter
    # to the manifest audit with no way to see what the manifest sits in.
    assert "apk_analysis" in groups, groups
    surface = [item for item in plan["candidates"]
               if item["tool"]["function_group"] == "apk_analysis"]
    assert surface[0]["argv"] == ["/tmp/app.apk"], surface[0]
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


def test_an_in_scope_target_is_offered_and_ticked(client, auth, declare_the_catalogue):
    declare_the_catalogue()
    # The fixture program's posture is a recorded reading, not a live policy, so
    # the caller consents to standing on it: that is what attested means here.
    result = suggestions(client, auth, target=SCOPE_HOST, program="test-program",
                         allow_attested=True)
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


def test_a_policy_that_forbids_automation_refuses_every_row_and_quotes_it(client, auth, monkeypatch, declare_the_catalogue):
    declare_the_catalogue()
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
    # Every automated row is refused and quotes the sentence. A passive row is not:
    # the program forbade the scanner, and a tool that sends the one request a
    # person sends is what the policy still leaves open (tests/test_passive_path.py).
    for item in result["candidates"]:
        if program_rules.tool_class(item["id"]) == program_rules.CLASS_PASSIVE:
            assert item["runnable"] is True, item["id"]
            continue
        assert item["runnable"] is False, item["id"]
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


def test_a_preview_does_not_spend_the_rate_limit_the_run_needs(profile, 
    client, auth, engagements_dir, declare_the_catalogue):
    declare_the_catalogue()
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
        "policy_read": {"at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                        "sha256": "0" * 64},
        "rate_limit_per_minute": 1,
        "assets": [{"type": "exact", "value": SCOPE_HOST}],
        "out_of_scope": [],
        "automation": {"state": "allowed",
                       "quote": "Automated scanning of the in-scope assets is permitted.",
                       "section": "Testing rules"},
    }
    with open(os.path.join(engagements_dir, "test-program.json"), "w", encoding="utf-8") as handle:
        json.dump(record, handle)

    for _ in range(3):
        result = suggestions(client, auth, target=SCOPE_HOST, program="test-program",
                             allow_attested=True)
        assert result["runnable_count"] > 0

    run = client.post(
        "/api/run_tool/http_methods_tester",
        json={"args": [SCOPE_HOST], "program": "test-program", "allow_attested": True},
        headers=auth,
    )
    assert run.status_code != 429, run.get_json()
    assert run.status_code != 403, run.get_json()
    assert run.get_json()["authorization"]["verification"] == "verified"


def test_a_row_the_panel_offers_is_a_row_the_gate_accepts(profile, client, auth, declare_the_catalogue):
    declare_the_catalogue()
    """The invariant the panel rests on: runnable means the run is not refused."""
    result = suggestions(client, auth, target=SCOPE_HOST, program="test-program",
                         allow_attested=True)
    offered = [item for item in result["candidates"] if item["runnable"]][:2]
    assert offered
    for item in offered:
        run = client.post(
            "/api/run_tool/%s" % item["id"],
            json={"args": item["argv"], "program": "test-program", "allow_attested": True},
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
    # The panel mounts on the tool page. The home page is the door now and carries no tool
    # interface at all, so it is asserted to carry none rather than to carry this one.
    body = client.get("/tool/crtsh").get_data(as_text=True)
    assert "suggest-mount" in body
    assert "/static/js/suggestions.js" in body
    home = client.get("/").get_data(as_text=True)
    assert "suggest-mount" not in home
    assert "/static/js/suggestions.js" not in home


def test_the_panel_is_not_implemented_twice():
    """A placement change, not a second implementation: the markup and the call
    live in the shared module, and neither template may carry its own copy."""
    for name in ("index.html", "tool_detail.html"):
        with open(os.path.join(BASE_DIR, "templates", name), encoding="utf-8") as handle:
            text = handle.read()
        assert "suggest-list" not in text, name
        assert "api/tool_suggestions" not in text, name
        assert "suggest-run" not in text, name


# -- one program, one set of facts -------------------------------------------
POLICY_WITH_AUTOMATION = (
    "## Policy\n\n| Topic | Rule |\n| --- | --- |\n"
    "| Automation | Automated tools, scripts, bots, and high-volume attacks are prohibited |\n"
)
POLICY_WITHOUT_AUTOMATION = (
    "We welcome reports. Include clear steps to reproduce and the impact."
)

H1_HEADERS = {"X-HackerOne-Username": "researcher", "X-HackerOne-Token": "token"}


class _HackerOne:
    """Programs routed by URL, with a switch to break the record endpoint."""

    def __init__(self, programs, fail_record_for=()):
        self.programs = programs
        self.fail_record_for = set(fail_record_for)

    @staticmethod
    def _response(payload, status=200):
        class _R:
            def __init__(self, body, code):
                self.status_code = code
                self._body = body

            def json(self):
                return self._body

        return _R(payload, status)

    def get(self, url, params=None, auth=None, headers=None, timeout=None):
        url = str(url)
        for handle, record in self.programs.items():
            if url.endswith("/programs/" + handle):
                if handle in self.fail_record_for:
                    return self._response({}, status=500)
                return self._response(
                    {
                        "data": {
                            "type": "program",
                            "attributes": {
                                "handle": handle,
                                "name": handle,
                                "state": "public_mode",
                                "policy": record["policy"],
                            },
                        }
                    }
                )
            if "/programs/%s/structured_scopes" % handle in url:
                return self._response(
                    {
                        "data": [
                            {
                                "type": "structured-scope",
                                "attributes": dict(
                                    asset,
                                    eligible_for_submission=True,
                                    eligible_for_bounty=False,
                                ),
                            }
                            for asset in record["assets"]
                        ]
                    }
                )
            if "/programs/%s/scope_exclusions" % handle in url:
                return self._response({"data": []})
        if url.endswith("/programs"):
            return self._response(
                {
                    "data": [
                        {
                            "type": "program",
                            "attributes": {
                                "handle": handle,
                                "name": handle,
                                "state": "public_mode",
                                "policy": record["policy"],
                            },
                        }
                        for handle, record in self.programs.items()
                    ]
                }
            )
        return self._response({"data": []}, status=404)


@pytest.fixture
def hackerone(monkeypatch):
    import sys

    from engine import hackerone_api

    def install(programs, fail_record_for=()):
        fake = _HackerOne(programs, fail_record_for)
        monkeypatch.setitem(sys.modules, "requests", fake)
        hackerone_api.CACHE.clear()
        hackerone_api._LIST_ATTRIBUTES.clear()
        return fake

    return install


PROGRAM_A = {
    "policy": POLICY_WITH_AUTOMATION,
    "assets": [{"asset_type": "URL", "asset_identifier": "https://api.hackerone.com/v1"}],
}
PROGRAM_B = {
    "policy": POLICY_WITHOUT_AUTOMATION,
    "assets": [{"asset_type": "other", "asset_identifier": "ASN: 13335"}],
}


def h1_headers(auth):
    headers = dict(auth)
    headers.update(H1_HEADERS)
    return headers


def card(client, auth, handle):
    response = client.get(
        "/api/hackerone/programs/%s/scope" % handle, headers=h1_headers(auth)
    )
    assert response.status_code == 200, response.get_json()
    return response.get_json()["result"]


def h1_panel(client, auth, **body):
    response = client.post("/api/tool_suggestions", json=body, headers=h1_headers(auth))
    assert response.status_code == 200, response.get_json()
    return response.get_json()["result"]


def test_two_programs_in_sequence_agree_across_card_panel_and_run(client, auth, hackerone):
    """The card, the panel and the gate must all speak for the same program."""
    hackerone({"prog-a": PROGRAM_A, "prog-b": PROGRAM_B})
    first = card(client, auth, "prog-a")
    assert first["rules"]["status"] == "blocked"
    assert "Automated tools" in first["rules"]["message"]

    second = card(client, auth, "prog-b")
    # This policy never mentions automated tools, so it says nothing about them.
    # It is not a prohibition and it is not a permission: the card, the panel and
    # the run all have to say the same "we could not determine permission", which
    # is the agreement this test exists to check.
    assert second["rules"]["status"] == "unknown", second["rules"]
    assert second["policy"] and "Automated tools" not in second["policy"]

    panel = h1_panel(
        client, auth, target="api.hackerone.com", program="prog-b", scope_mode="program"
    )
    run = client.post(
        "/api/run_tool/http_methods_tester",
        json={"args": ["api.hackerone.com"], "program": "prog-b", "scope_mode": "program"},
        headers=h1_headers(auth),
    )
    body = run.get_json()
    assert run.status_code >= 400
    panel_reason = panel["candidates"][0]["refused_reason"]
    assert panel_reason == body["error"]["message"], (panel_reason, body["error"])
    assert "Automated tools" not in panel_reason
    assert "Automated tools" not in body["error"]["message"]

    # The Auto Recon Workflow box is a fourth reader of "which program". It has no
    # program field of its own, so it answers from the same helper as the rest,
    # and it clears what the previous program produced.
    workflow = client.post(
        "/api/workflow/recon",
        json={"target": "api.hackerone.com", "program": "prog-b", "scope_mode": "program"},
        headers=h1_headers(auth),
    )
    # prog-b's only asset is an ASN, which a hostname scan cannot match, so this
    # is the "no host assets" refusal rather than a scope mismatch: either way it
    # answers for prog-b and never for the program read before it.
    assert workflow.status_code in (403, 502), workflow.get_json()
    workflow_message = workflow.get_json()["error"]["message"]
    assert "prog-a" not in workflow_message
    assert "1 other" in workflow_message

    from pathlib import Path

    # The workflow box is off the home page, so its wiring is gone with it; the program
    # event it carried still has to reach the tool page's panel.
    home = Path("templates/index.html").read_text(encoding="utf-8")
    assert "workflow-box" not in home, "the operations panels are off the door"
    tool_page = Path("templates/tool_detail.html").read_text(encoding="utf-8")
    assert 'document.addEventListener("arsenal:program"' in tool_page
    assert 'out.innerText = "Ready..."' in tool_page


PROGRAM_C = {
    "policy": POLICY_WITHOUT_AUTOMATION,
    "assets": [
        {"asset_type": "URL", "asset_identifier": "https://api.hackerone.com/v1"},
        {
            "asset_type": "GOOGLE_PLAY_APP_ID",
            "asset_identifier": "com.twitter.android",
            "max_severity": "critical",
        },
    ],
}


def test_a_store_id_in_scope_is_in_scope_not_a_missing_asset(client, auth, hackerone):
    """com.twitter.android is listed, and a hostname scan still cannot check it.

    Saying "does not match any asset this scan can check" read as "out of scope"
    about an asset that is bounty eligible. The refusal now says what it is, with
    the program's own row for it, and names the tool that can read it.
    """
    hackerone({"spacexsi": PROGRAM_C})
    run = client.post(
        "/api/run_tool/crtsh",
        json={"args": ["com.twitter.android"], "program": "spacexsi", "scope_mode": "program"},
        headers=h1_headers(auth),
    )
    assert run.status_code == 403, run.get_json()
    error = run.get_json()["error"]
    assert error["detail"]["reason"] == "in_scope_wrong_scan_type", error
    message = error["message"]
    assert "is in scope for program 'spacexsi'" in message
    assert "google_play_app_id" in message
    assert "com.twitter.android" in message
    assert "max severity critical" in message
    assert "android_manifest_audit" in message
    assert "/tool/android_manifest_audit" in message
    assert "does not match any asset" not in message

    # A target the program does not list at all is still not_in_scope.
    absent = client.post(
        "/api/run_tool/crtsh",
        json={"args": ["nobody.example"], "program": "spacexsi", "scope_mode": "program"},
        headers=h1_headers(auth),
    )
    assert absent.status_code == 403
    absent_error = absent.get_json()["error"]
    assert absent_error["detail"]["reason"] == "not_in_scope"
    assert "does not match any asset" in absent_error["message"]
    assert "android_manifest_audit" not in absent_error["message"]


def test_the_panel_offers_the_tool_that_reads_a_store_id(client, auth, hackerone):
    hackerone({"spacexsi": PROGRAM_C})
    panel = h1_panel(
        client, auth, target="com.twitter.android", program="spacexsi", scope_mode="program"
    )
    ids = [row["id"] for row in panel["candidates"]]
    assert "android_manifest_audit" in ids, ids
    assert ids[0] == "android_manifest_audit", ids
    assert panel["detected_type"] == "google_play_app_id"
    notes = " ".join(panel.get("notes") or [])
    assert "store id, not a file" in notes
    assert "android_manifest_audit" in notes
    # the row says why it cannot open a package id, and names its own artefact
    row = [r for r in panel["candidates"] if r["id"] == "android_manifest_audit"][0]
    assert row["runnable"] is False
    assert "is a store id, not a file" in row["refused_reason"]
    assert "an APK or AAB" in row["refused_reason"]
    assert "/tool/android_manifest_audit" in row["refused_reason"]
    # no hostname tool is offered as runnable against a package id
    for other_row in panel["candidates"]:
        assert not other_row.get("runnable"), other_row


def test_with_no_program_selected_nothing_borrows_the_previous_policy(client, auth, hackerone):
    hackerone({"prog-a": PROGRAM_A})
    assert card(client, auth, "prog-a")["rules"]["status"] == "blocked"

    panel = suggestions(client, auth, target="api.hackerone.com")
    assert panel["runnable_count"] == 0
    for row in panel["candidates"]:
        assert "No program is selected" in row["refused_reason"]
        assert "Automated tools" not in row["refused_reason"]

    run = client.post(
        "/api/run_tool/http_methods_tester",
        json={"args": ["api.hackerone.com"]},
        headers=auth,
    )
    assert run.status_code == 400
    assert run.get_json()["error"]["detail"]["reason"] == "program_required"


def test_the_gate_reads_the_policy_the_card_read(client, auth, hackerone):
    """Even when the program record stops answering after the card was read."""
    fake = hackerone({"prog-c": PROGRAM_A})
    first = card(client, auth, "prog-c")
    assert first["rules"]["status"] == "blocked"

    # The record endpoint now fails; the gate must still read the policy the card
    # read, rather than fall silent or borrow another program's.
    fake.fail_record_for.add("prog-c")
    run = client.post(
        "/api/run_tool/http_methods_tester",
        json={"args": ["api.hackerone.com"], "program": "prog-c", "scope_mode": "program"},
        headers=h1_headers(auth),
    )
    body = run.get_json()
    assert run.status_code == 403, body
    assert body["error"]["detail"]["reason"] == "program_rule_forbidden"
    assert "Automated tools" in body["error"]["message"]


def test_a_stored_engagement_with_no_policy_read_date_is_refused(profile, client, auth,
                                                                 engagements_dir,
                                                                 declare_the_catalogue):
    declare_the_catalogue()
    """No date means no proof the reading is under the freshness limit.

    Nour's ruling, 27 Dec 2026. The engagement says what the program's posture was
    and does not say when its policy was read, so the gate treats the reading as
    undated and refuses the run until the policy is read again. The refusal names
    the missing date rather than calling the reading old.
    """
    record = {
        "program": "test-program",
        "program_name": "Test Program",
        "program_url": "https://hackerone.com/test-program",
        "source": "manual",
        "stored_at": "2026-12-15T12:00:00.000Z",
        "rate_limit_per_minute": 50,
        "assets": [{"type": "exact", "value": SCOPE_HOST}],
        "out_of_scope": [],
        "automation": {"state": "allowed",
                       "quote": "Automated scanning of the in-scope assets is permitted.",
                       "section": "Testing rules"},
    }
    with open(os.path.join(engagements_dir, "test-program.json"), "w", encoding="utf-8") as handle:
        json.dump(record, handle)

    run = client.post(
        "/api/run_tool/http_methods_tester",
        json={"args": [SCOPE_HOST], "program": "test-program", "allow_attested": True},
        headers=auth,
    )
    assert run.status_code == 403, run.get_json()
    body = run.get_json()
    assert "records no date" in json.dumps(body), body
    assert "until the policy is read again" in json.dumps(body), body


def test_a_read_date_derived_from_the_records_creation_is_not_a_read(profile, client, auth,
                                                                     engagements_dir,
                                                                     declare_the_catalogue):
    declare_the_catalogue()
    """Only a recorded policy read counts, never a timestamp that came with the record.

    Nour's ruling, 27 Dec 2026: `policy_read_at` is never filled from `created_at`
    or any nearby write time, it comes from an actual read. The pin is that the
    date only counts inside `policy_read`, with the text that was read. A record
    that carries a recent `created_at` and a recent bare date, and no record of a
    read, is refused: otherwise creating an engagement would date its policy.
    """
    record = {
        "program": "test-program",
        "program_name": "Test Program",
        "program_url": "https://hackerone.com/test-program",
        "source": "manual",
        "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "stored_at": "2026-12-15T12:00:00.000Z",
        "policy_read_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "rate_limit_per_minute": 50,
        "assets": [{"type": "exact", "value": SCOPE_HOST}],
        "out_of_scope": [],
        "automation": {"state": "allowed",
                       "quote": "Automated scanning of the in-scope assets is permitted.",
                       "section": "Testing rules"},
    }
    with open(os.path.join(engagements_dir, "test-program.json"), "w", encoding="utf-8") as handle:
        json.dump(record, handle)

    run = client.post(
        "/api/run_tool/http_methods_tester",
        json={"args": [SCOPE_HOST], "program": "test-program", "allow_attested": True},
        headers=auth,
    )
    assert run.status_code == 403, run.get_json()
    assert "records no date" in json.dumps(run.get_json())
