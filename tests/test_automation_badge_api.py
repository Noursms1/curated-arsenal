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
    program_automation.remember(store, "capital-com", program_automation.FORBIDDEN, "sha")
    program_automation.remember(store, "acme", program_automation.PERMITTED, "sha")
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
