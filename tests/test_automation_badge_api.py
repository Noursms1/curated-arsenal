# -*- coding: utf-8 -*-
"""The program list carries the automation answer, and only where it was earned.

The badge exists so a person does not open every program to learn whether it
forbids automated testing. The list must never fetch a policy per row, and a row
whose policy was never read must say `not stated` rather than `permitted`.
"""
from __future__ import annotations

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import app as app_module  # noqa: E402
from conftest import TEST_KEY  # noqa: E402
from engine import hackerone_api, program_automation  # noqa: E402


class Store:
    def __init__(self):
        self.doc = None

    def load_doc(self):
        return self.doc

    def save_doc(self, doc):
        self.doc = doc


def headers():
    return {"X-Arsenal-Key": TEST_KEY, hackerone_api.USERNAME_HEADER: "user",
            hackerone_api.TOKEN_HEADER: "token"}


def test_a_row_is_badged_from_the_cache_and_the_rest_say_not_read(client, monkeypatch):
    store = Store()
    program_automation.remember(store, "capital-com", program_automation.FORBIDDEN,
                                source=program_automation.SOURCE_PROGRAM_SCOPE,
                                policy_text_sha256="sha")
    program_automation.remember(store, "acme", program_automation.PERMITTED,
                                source=program_automation.SOURCE_PROGRAM_SCOPE,
                                policy_text_sha256="sha")
    monkeypatch.setattr(app_module, "_automation_store", lambda: store)
    fetched = []

    def fake_programs(username, token, **_kwargs):
        fetched.append(1)
        return {"programs": [{"handle": "capital-com"}, {"handle": "acme"}, {"handle": "unknown"}],
                "count": 3}

    monkeypatch.setattr(hackerone_api, "fetch_programs", fake_programs)
    body = client.get("/api/hackerone/programs", headers=headers()).get_json()["result"]
    rows = {row["handle"]: row for row in body["programs"]}
    assert rows["capital-com"]["automation"] == program_automation.FORBIDDEN
    assert rows["acme"]["automation"] == program_automation.PERMITTED
    # A row nothing has read is `not_read`: no claim that the policy is silent.
    assert rows["unknown"]["automation"] == program_automation.NOT_READ
    assert rows["unknown"]["automation_source"] == "not_read"
    # One call for the list, none per row.
    assert len(fetched) == 1


def test_reading_a_program_remembers_its_badge_for_the_list(client, monkeypatch):
    store = Store()
    monkeypatch.setattr(app_module, "_automation_store", lambda: store)
    monkeypatch.setattr(
        hackerone_api, "fetch_program_detail",
        lambda handle, username, token, **_kw: {
            "policy": "Automated scanning is not permitted on this program.",
            "brief": {"status": "ok", "items": [
                {"id": "automated_scanning", "state": "forbidden"}]},
        },
    )
    body = client.get("/api/hackerone/programs/capital-com/scope", headers=headers()).get_json()["result"]
    assert body["automation"] == program_automation.FORBIDDEN
    assert program_automation.recall(store, "capital-com")["badge"] == program_automation.FORBIDDEN


def test_a_program_whose_policy_could_not_be_read_is_not_badged_permitted(client, monkeypatch):
    store = Store()
    monkeypatch.setattr(app_module, "_automation_store", lambda: store)
    monkeypatch.setattr(
        hackerone_api, "fetch_program_detail",
        lambda handle, username, token, **_kw: {
            "policy": None,
            "brief": {"status": "unavailable", "reason": "policy_unavailable",
                      "items": [{"id": "automated_scanning", "state": "not_stated"}]},
        },
    )
    body = client.get("/api/hackerone/programs/acme/scope", headers=headers()).get_json()["result"]
    assert body["automation"] == program_automation.READ_FAILED


# -- the badge from the policy the list itself carries -----------------------
def _seed_list(username, handle, attributes):
    """The raw program attributes the list call stores for the detail path."""
    hackerone_api._remember_program_attributes(username, handle, attributes)


def _list_with_policies(monkeypatch, policies):
    """A program list that carries these policies, as HackerOne's own list does."""
    def fake_programs(username, token, **_kwargs):
        rows = []
        for handle, policy in policies.items():
            attributes = {"handle": handle, "name": handle}
            if policy is not None:
                attributes["policy"] = policy
            _seed_list(username, handle, attributes)
            rows.append({"handle": handle, "name": handle})
        return {"programs": rows, "count": len(rows)}

    monkeypatch.setattr(hackerone_api, "fetch_programs", fake_programs)


def test_a_policy_the_list_carries_gives_the_same_verdict_as_opening_the_program(client, monkeypatch):
    store = Store()
    monkeypatch.setattr(app_module, "_automation_store", lambda: store)
    text = "Automated scanning is not permitted on this program."
    _list_with_policies(monkeypatch, {"capital-com": text})
    row = client.get("/api/hackerone/programs", headers=headers()).get_json()["result"]["programs"][0]
    # The same text through the parse the detail path uses: one verdict, not two.
    detail_brief = hackerone_api._brief(text, [], read_ok=True, truncated=False, handle="capital-com")
    assert program_automation.badge(detail_brief) == program_automation.FORBIDDEN
    assert row["automation"] == program_automation.FORBIDDEN


def test_a_badge_the_list_earned_says_the_list_earned_it(client, monkeypatch):
    store = Store()
    monkeypatch.setattr(app_module, "_automation_store", lambda: store)
    _list_with_policies(monkeypatch, {"capital-com": "Automated scanning is not permitted."})
    client.get("/api/hackerone/programs", headers=headers())
    entry = program_automation.recall(store, "capital-com")
    assert entry["source"] == program_automation.SOURCE_PROGRAM_LIST
    # The prose it read is hashed; the scope it did not read is not claimed.
    assert entry["policy_text_sha256"]
    assert entry["scope_text_sha256"] is None


def test_a_list_load_never_downgrades_a_scope_read(client, monkeypatch):
    store = Store()
    monkeypatch.setattr(app_module, "_automation_store", lambda: store)
    program_automation.remember(store, "capital-com", program_automation.FORBIDDEN,
                                source=program_automation.SOURCE_PROGRAM_SCOPE,
                                policy_text_sha256="prose-hash", scope_text_sha256="scope-hash")
    text = "Automated scanning is allowed on this program."
    _list_with_policies(monkeypatch, {"capital-com": text})
    # What the list text would earn on its own, so the test proves the stored
    # reading is what held rather than that both readings happened to agree.
    alone = program_automation.badge(
        hackerone_api._brief(text, [], read_ok=True, truncated=False, handle="capital-com"))
    assert alone != program_automation.FORBIDDEN
    row = client.get("/api/hackerone/programs", headers=headers()).get_json()["result"]["programs"][0]
    assert row["automation"] == program_automation.FORBIDDEN
    entry = program_automation.recall(store, "capital-com")
    assert entry["source"] == program_automation.SOURCE_PROGRAM_SCOPE
    assert entry["scope_text_sha256"] == "scope-hash"


def test_a_program_the_list_carried_no_policy_for_stays_not_read(client, monkeypatch):
    store = Store()
    monkeypatch.setattr(app_module, "_automation_store", lambda: store)
    _list_with_policies(monkeypatch, {"empty": None, "blank": "   "})
    rows = {row["handle"]: row
            for row in client.get("/api/hackerone/programs", headers=headers()).get_json()["result"]["programs"]}
    # No policy text is not a policy that is silent: nothing was read.
    assert rows["empty"]["automation"] == program_automation.NOT_READ
    assert rows["blank"]["automation"] == program_automation.NOT_READ
    assert program_automation.recall(store, "empty") is None
