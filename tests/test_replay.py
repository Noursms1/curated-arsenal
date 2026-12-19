# -*- coding: utf-8 -*-
"""The replay layer: one request, one insertion point, a capped payload run.

No test here opens a socket. The sender is replaced, so what is checked is the
request that would have gone out and the accounting around it.
"""
from __future__ import annotations

import json

import pytest

from engine import replay


def _fetch(answer=None):
    sent = []

    def fetcher(req):
        sent.append(req)
        return answer or {
            "status": 200, "length": 12, "body": "hello", "headers": {"content-type": "text/html"},
            "content_type": "text/html", "location": "", "elapsed_ms": 3, "error": "",
        }

    fetcher.sent = sent
    return fetcher


def test_a_query_parameter_is_encoded_so_the_payload_arrives_as_one_value():
    req = replay.request("GET", "https://h.example/search?q=1&page=2",
                         place={"in": "query", "name": "q"})
    placed = replay.with_payload(req, "' OR '1'='1")
    assert placed["url"].startswith("https://h.example/search?q=")
    assert "%27%20OR%20%271%27%3D%271" in placed["url"]
    assert "page=2" in placed["url"], "the other parameters stay as they were"


def test_a_query_parameter_the_url_does_not_carry_yet_is_added():
    req = replay.request("GET", "https://h.example/search",
                         place={"in": "query", "name": "q"})
    placed = replay.with_payload(req, "zqxjkv9137")
    assert placed["url"] == "https://h.example/search?q=zqxjkv9137"


def test_a_body_field_and_a_json_field_are_set_in_their_own_shape():
    form = replay.request("POST", "https://h.example/login", body="user=a&pass=b",
                          place={"in": "body", "name": "pass"})
    placed = replay.with_payload(form, "zqxjkv9137")
    assert "pass=zqxjkv9137" in placed["body"]
    assert placed["headers"]["Content-Type"] == "application/x-www-form-urlencoded"

    payload = replay.request("POST", "https://h.example/api", body=json.dumps({"user": "a"}),
                             place={"in": "json", "name": "name"})
    placed = replay.with_payload(payload, "zqxjkv9137")
    assert json.loads(placed["body"]) == {"user": "a", "name": "zqxjkv9137"}
    assert placed["headers"]["Content-Type"] == "application/json"


def test_a_header_and_a_path_insertion_point_are_both_supported():
    header = replay.request("GET", "https://h.example/", place={"in": "header", "name": "X-Forwarded-For"})
    assert replay.with_payload(header, "127.0.0.1")["headers"]["X-Forwarded-For"] == "127.0.0.1"

    path = replay.request("GET", "https://h.example/item/{id}/view", place={"in": "path", "name": "id"})
    assert replay.with_payload(path, "1")["url"] == "https://h.example/item/1/view"


def test_an_insertion_point_without_a_name_is_refused():
    req = replay.request("GET", "https://h.example/", place={"in": "query", "name": ""})
    with pytest.raises(ValueError):
        replay.with_payload(req, "x")
    bad = replay.request("GET", "https://h.example/", place={"in": "cookie", "name": "q"})
    with pytest.raises(ValueError):
        replay.with_payload(bad, "x")


def test_the_run_sends_a_baseline_then_each_payload_and_counts_requests():
    fetcher = _fetch()
    req = replay.request("GET", "https://h.example/s", place={"in": "query", "name": "q"})
    out = replay.run(req, ["a", "b"], delay=0, fetcher=fetcher)
    assert out["requests"] == 3
    assert out["baseline"]["status"] == 200
    assert [item["payload"] for item in out["attempts"]] == ["a", "b"]
    assert len(fetcher.sent) == 3


def test_the_cap_counts_requests_and_names_what_it_did_not_send():
    fetcher = _fetch()
    req = replay.request("GET", "https://h.example/s", place={"in": "query", "name": "q"})
    out = replay.run(req, ["a", "b", "c", "d"], max_requests=3, delay=0, fetcher=fetcher)
    assert out["requests"] == 3
    assert len(out["attempts"]) == 2, "one request is the baseline"
    assert out["skipped_payloads"] == 2
    assert "over the cap of 3" in out["sentence"]


def test_a_cap_of_zero_sends_nothing():
    fetcher = _fetch()
    req = replay.request("GET", "https://h.example/s", place={"in": "query", "name": "q"})
    out = replay.run(req, ["a"], max_requests=0, delay=0, fetcher=fetcher)
    assert out["requests"] == 0
    assert fetcher.sent == []
    assert out["state"] == "capped"


def test_payloads_are_spaced_by_the_delay():
    waits = []
    req = replay.request("GET", "https://h.example/s", place={"in": "query", "name": "q"})
    replay.run(req, ["a", "b", "c"], delay=2.0, fetcher=_fetch(), sleeper=waits.append)
    assert waits == [2.0, 2.0]


def test_a_request_that_does_not_answer_is_recorded_as_an_error_not_a_result():
    def failing(req):
        return {"status": None, "length": 0, "body": "", "headers": {}, "content_type": "",
                "location": "", "elapsed_ms": 1, "error": "ConnectionError: refused"}

    req = replay.request("GET", "https://h.example/s", place={"in": "query", "name": "q"})
    out = replay.run(req, ["a"], delay=0, fetcher=failing)
    assert out["baseline"]["status"] is None
    assert "did not answer" in out["sentence"]
    assert out["attempts"][0]["response"]["error"]


def test_every_named_payload_set_is_available_and_non_empty():
    for name in replay.PAYLOAD_NAMES:
        assert replay.payloads(name), name
    assert replay.payloads("no-such-set") == replay.PAYLOADS["marker"]


def test_append_mode_keeps_the_value_the_parameter_already_had():
    """sql_injection_error_based_time_based_boo sends original_value + payload;
    replacing the value would change what that tool sends."""
    req = replay.request("GET", "https://h.example/search?q=widget&page=2",
                         place={"in": "query", "name": "q", "mode": "append"})
    placed = replay.with_payload(req, "' AND 1=1")
    assert placed["url"].startswith("https://h.example/search?q=widget%27%20AND%201%3D1")
    assert "page=2" in placed["url"]


def test_append_mode_works_in_a_body_and_in_a_header():
    form = replay.request("POST", "https://h.example/login", body="user=a&pass=b",
                          place={"in": "body", "name": "pass", "mode": "append"})
    assert "pass=bzqxjkv9137" in replay.with_payload(form, "zqxjkv9137")["body"]

    header = replay.request("GET", "https://h.example/", headers={"X-Trace": "abc"},
                            place={"in": "header", "name": "X-Trace", "mode": "append"})
    assert replay.with_payload(header, "-zqx")["headers"]["X-Trace"] == "abc-zqx"


def test_a_path_segment_can_be_named_by_index_or_by_value():
    """idor_test walks ids in a real path: /api/objects/17 has no placeholder."""
    by_index = replay.request("GET", "https://h.example/api/objects/17/items",
                              place={"in": "path", "index": 2})
    assert replay.with_payload(by_index, "18")["url"] == "https://h.example/api/objects/18/items"

    by_match = replay.request("GET", "https://h.example/api/objects/17",
                              place={"in": "path", "match": "17"})
    assert replay.with_payload(by_match, "99")["url"] == "https://h.example/api/objects/99"


def test_a_path_index_that_does_not_exist_says_so_instead_of_guessing():
    req = replay.request("GET", "https://h.example/api/objects", place={"in": "path", "index": 9})
    with pytest.raises(ValueError):
        replay.with_payload(req, "1")


def test_run_requests_sends_prepared_requests_under_the_same_cap():
    """bypass_403 varies the whole request, not one insertion point."""
    fetcher = _fetch()
    prepared = [
        {"method": "GET", "url": "https://h.example/admin", "label": "plain"},
        {"method": "POST", "url": "https://h.example/admin", "label": "post"},
        {"method": "GET", "url": "https://h.example//admin", "label": "double slash"},
    ]
    out = replay.run_requests(prepared, delay=0, fetcher=fetcher)
    assert out["requests"] == 3
    assert [item["label"] for item in out["attempts"]] == ["plain", "post", "double slash"]
    assert out["attempts"][1]["request"]["method"] == "POST"
    assert out["attempts"][0]["response"]["status"] == 200


def test_run_requests_stops_at_the_cap_and_names_what_it_did_not_send():
    fetcher = _fetch()
    prepared = [{"method": "GET", "url": "https://h.example/p%d" % i} for i in range(5)]
    out = replay.run_requests(prepared, max_requests=2, delay=0, fetcher=fetcher)
    assert out["requests"] == 2
    assert out["skipped_requests"] == 3
    assert "over the cap of 2" in out["sentence"]


def test_a_path_index_one_past_the_end_appends_the_segment():
    """idor_test builds /api/objects/<id> from a resource path that carries no
    id of its own."""
    req = replay.request("GET", "https://h.example/api/objects",
                         place={"in": "path", "index": 2})
    assert replay.with_payload(req, "17")["url"] == "https://h.example/api/objects/17"
