# -*- coding: utf-8 -*-
"""Callbacks as a first-class answer: offered by the engine, settled by it.

The service is replaced in every test here. What is checked is the decision:
proven only when an interaction arrived, unproven with a reason otherwise, and
never a finding when nothing was sent.
"""
from __future__ import annotations

import pytest

from engine import callbacks


def _offer(monkeypatch, host="abc.oast.example"):
    monkeypatch.setattr(callbacks.oast, "callback_host", lambda session=None: host)
    return callbacks.offer(2, label="x")


def test_the_engine_offers_a_host_and_a_payload_url_for_each_check(monkeypatch):
    offered = _offer(monkeypatch)
    assert offered["available"] is True
    assert offered["host"] == "abc.oast.example"
    assert len(offered["payloads"]) == 2
    assert all(item["url"].startswith("http://abc.oast.example/") for item in offered["payloads"])
    # Each payload carries its own token, so two checks cannot claim one another.
    assert offered["payloads"][0]["url"] != offered["payloads"][1]["url"]


def test_a_deployment_without_a_host_says_so_and_claims_nothing(monkeypatch):
    monkeypatch.setattr(callbacks.oast, "callback_host", lambda session=None: None)
    offered = callbacks.offer(1)
    assert offered["available"] is False
    settled = callbacks.settle(offered, poller=lambda *a, **k: pytest.fail("must not poll"))
    assert settled["state"] == "unproven"
    assert settled["reason"] == "no_host"


def test_an_interaction_that_arrived_is_proven(monkeypatch):
    offered = _offer(monkeypatch)
    label = offered["payloads"][0]["label"]

    def poller(session=None, attempts=1, delay=0.0):
        return [{"protocol": "http", "host": "abc.oast.example",
                 "request_line": "GET /%s HTTP/1.1" % label, "full_id": label}]

    settled = callbacks.settle(offered, poller=poller)
    assert settled["state"] == "proven"
    assert "nobody else could have made" in settled["sentence"]
    assert settled["interactions"]


def test_an_interaction_for_another_host_is_not_this_checks_proof(monkeypatch):
    offered = _offer(monkeypatch)

    def poller(session=None, attempts=1, delay=0.0):
        return [{"protocol": "http", "host": "other.oast.example",
                 "request_line": "GET /nothing HTTP/1.1", "full_id": "zzz"}]

    settled = callbacks.settle(offered, poller=poller)
    assert settled["state"] == "unproven"
    assert settled["reason"] == "nothing_came_back"


def test_a_poll_that_failed_is_unproven_with_its_reason_not_a_clean_negative(monkeypatch):
    offered = _offer(monkeypatch)

    def poller(session=None, attempts=1, delay=0.0):
        raise RuntimeError("connection refused")

    settled = callbacks.settle(offered, poller=poller)
    assert settled["state"] == "unproven"
    assert settled["reason"] == "callback_service_unavailable"
    assert "connection refused" in settled["sentence"]


def test_a_payload_that_was_never_sent_is_not_a_negative_about_the_target(monkeypatch):
    offered = _offer(monkeypatch)
    settled = callbacks.settle(offered, sent=False, poller=lambda *a, **k: pytest.fail("must not poll"))
    assert settled["reason"] == "not_sent"


def test_the_run_summary_counts_what_came_back():
    items = [
        {"state": "proven", "host": "a.oast.example", "sentence": "came back"},
        {"state": "unproven", "host": "a.oast.example", "reason": "nothing_came_back"},
    ]
    summary = callbacks.summarise(items)
    assert summary["state"] == "used"
    assert summary["hosts"] == ["a.oast.example"]
    assert summary["counts"] == {"offered": 2, "proven": 1, "unproven": 1}
    assert "1 of 2 callback(s) came back" in summary["sentence"]


def test_a_run_with_no_callback_says_so_instead_of_staying_silent():
    summary = callbacks.summarise([])
    assert summary["state"] == "unused"
    assert summary["sentence"] == "No check in this run asked for a callback."


def test_a_tool_block_is_translated_into_the_run_level_shape():
    items = callbacks.from_tool_results([
        {"tool_id": "ssrf_v7", "callback": {"host": "h.oast.example", "proven": True,
                                            "payloads": ["http://h.oast.example/x"],
                                            "interactions": [{"protocol": "http"}]}},
        {"tool_id": "xss_stored", "callback": {"host": "h.oast.example", "proven": False,
                                               "reason": "nothing_came_back"}},
        {"tool_id": "no_callback"},
    ])
    assert [item["state"] for item in items] == ["proven", "unproven"]
    assert items[0]["tool_id"] == "ssrf_v7"
    assert items[1]["reason"] == "nothing_came_back"
