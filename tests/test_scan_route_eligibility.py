# -*- coding: utf-8 -*-
"""The scan route asks the account question, from the platform's own record.

`app._scan_eligibility` is the only place the route turns a program record into a
decision. Two things are held here: a record that reads becomes a decision the run path
can obey, and a record that cannot be read becomes no decision at all - never an
assumed permission.
"""
from __future__ import annotations

import datetime
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app  # noqa: E402
from engine import hackerone_api, scan_eligibility  # noqa: E402


def _hours_ago(hours: float) -> str:
    moment = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=hours)
    return moment.strftime("%Y-%m-%dT%H:%M:%SZ")


def _profile(state: str = "allowed") -> dict:
    return {
        "handle": "acme",
        "name": "Acme",
        "source": {"url": "https://hackerone.com/acme", "fetched_at": _hours_ago(2),
                   "retrieved_via": "HackerOne public program record (team.policy)"},
        "automation": {"state": state, "quote": "Automated scanning is welcome within scope.",
                       "section": "Program Rules"},
        "policy_read": {"at": _hours_ago(2), "sha256": "a" * 64},
    }


def _detail(**over) -> dict:
    detail = {
        "handle": "acme",
        "state": "public_mode",
        "submission_state": "open",
        "offers_bounties": True,
        "policy": "Automated scanning is welcome within scope.",
        "assets": [{"asset_identifier": "acme.test", "asset_type": "WILDCARD"}],
    }
    detail.update(over)
    return detail


@pytest.fixture
def credentials(monkeypatch):
    monkeypatch.setattr(app, "_hackerone_credentials", lambda: ("nsmso1", "token"))
    return ("nsmso1", "token")


def test_a_readable_program_record_becomes_a_decision_the_run_path_obeys(monkeypatch, credentials):
    monkeypatch.setattr(hackerone_api, "fetch_program_detail",
                        lambda *a, **k: _detail())
    decision = app._scan_eligibility({"program": "acme"}, "acme", _profile(), "hackerone")
    assert decision is not None
    assert decision["reader"] == scan_eligibility.READER
    assert decision["verdict"] == "allowed", decision
    assert decision["evidence"]["submission_state"]["value"] == "open"


def test_a_paused_record_becomes_a_blocked_decision(monkeypatch, credentials):
    monkeypatch.setattr(hackerone_api, "fetch_program_detail",
                        lambda *a, **k: _detail(submission_state="paused"))
    decision = app._scan_eligibility({}, "acme", _profile(), "hackerone")
    assert decision["verdict"] == "blocked"
    assert decision["reason"] == "program_not_open"


def test_a_silent_policy_becomes_a_blocked_decision(monkeypatch, credentials):
    monkeypatch.setattr(hackerone_api, "fetch_program_detail", lambda *a, **k: _detail())
    decision = app._scan_eligibility({}, "acme", _profile(state="not_stated"), "hackerone")
    assert decision["verdict"] == "blocked"
    assert decision["reason"] == "automation_not_stated"


def test_no_credentials_means_no_decision_rather_than_a_permission(monkeypatch):
    monkeypatch.setattr(app, "_hackerone_credentials", lambda: None)
    assert app._scan_eligibility({}, "acme", _profile(), "hackerone") is None


def test_an_unreadable_program_record_means_no_decision(monkeypatch, credentials):
    def explode(*args, **kwargs):
        raise hackerone_api.HackerOneUnavailable("the program record could not be read")

    monkeypatch.setattr(hackerone_api, "fetch_program_detail", explode)
    assert app._scan_eligibility({}, "acme", _profile(), "hackerone") is None


def test_another_platforms_record_is_not_read_as_hackerones(monkeypatch, credentials):
    monkeypatch.setattr(hackerone_api, "fetch_program_detail",
                        lambda *a, **k: pytest.fail("another platform's record was read"))
    assert app._scan_eligibility({}, "acme", _profile(), "bugcrowd") is None
    assert app._scan_eligibility({}, "acme", _profile(), "intigriti") is None


def test_no_program_means_no_decision():
    assert app._scan_eligibility({}, "", _profile(), "hackerone") is None
