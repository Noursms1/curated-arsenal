# -*- coding: utf-8 -*-
"""The archive source: URLs recorded for a host that serves nothing to read."""
from __future__ import annotations

import json

from engine.sources import archive, states


def _cdx(*urls):
    rows = [["original"]] + [[url] for url in urls]
    return json.dumps(rows)


def test_parse_cdx_drops_the_header_row_and_keeps_order():
    body = _cdx("https://api.example.com/a", "https://api.example.com/b")
    assert archive.parse_cdx(body) == [
        "https://api.example.com/a",
        "https://api.example.com/b",
    ]


def test_parse_cdx_of_a_body_that_is_not_json_is_empty_not_an_error():
    assert archive.parse_cdx("<html>nope</html>") == []
    assert archive.parse_cdx("") == []
    assert archive.parse_cdx(json.dumps({"urls": []})) == []


def test_discover_reports_what_it_asked_and_what_it_got():
    seen = {}

    def fetch(url, timeout):
        seen["url"] = url
        return _cdx("https://api.example.com/v1/users?id=1"), None

    result = archive.discover("api.example.com", fetch=fetch)
    assert result["state"] == states.ANSWERED
    assert result["count"] == 1
    assert "url=api.example.com/*" in seen["url"]
    assert "Wayback" in result["sentence"]


def test_discover_says_when_the_archive_holds_nothing():
    result = archive.discover("api.example.com", fetch=lambda url, timeout: ("[]", None))
    assert result["state"] == states.EMPTY
    assert result["count"] == 0
    assert "no URL" in result["sentence"]


def test_discover_says_why_it_could_not_ask():
    result = archive.discover(
        "api.example.com", fetch=lambda url, timeout: ("", "the archive answered 503")
    )
    assert result["state"] == states.COULD_NOT_ASK
    assert "503" in result["sentence"]


def test_entries_keep_the_host_and_read_query_parameters_as_observed():
    urls = [
        "https://api.example.com/v1/users?id=1&name=x",
        "https://other.example.com/v1/users?id=1",
        "https://api.example.com/v1/users",  # same path without the query: kept, it is another URL
        "https://api.example.com/v1/users?id=1&name=x",  # duplicate
    ]
    found = archive.entries(urls, "api.example.com")
    assert [item["value"] for item in found] == [
        "https://api.example.com/v1/users?id=1&name=x",
        "https://api.example.com/v1/users",
    ]
    first = found[0]
    assert first["kind"] == "api_endpoint"
    assert [param["name"] for param in first["parameters"]] == ["id", "name"]
    assert first["parameters"][0]["confidence"] == "observed"
    assert first["state"] == "referenced"
    assert first["existence"] == "unchecked"
    assert found[1]["parameters"] == []


def test_merge_fills_an_empty_step_and_says_where_the_paths_came_from():
    step = {"endpoints": [], "count": 0, "with_parameters": 0, "state": states.EMPTY,
            "sentence": "The page served no links to follow."}
    result = archive.discover(
        "api.example.com",
        fetch=lambda url, timeout: (_cdx("https://api.example.com/v1/users?id=1"), None),
    )
    merged = archive.merge(step, result, "api.example.com")
    assert merged["count"] == 1
    assert merged["with_parameters"] == 1
    assert merged["state"] == states.ANSWERED
    assert "no links to follow" in merged["sentence"]
    assert "Wayback" in merged["sentence"]


def test_merge_of_nothing_leaves_the_step_alone():
    step = {"endpoints": [], "count": 0, "state": states.EMPTY, "sentence": "Nothing."}
    merged = archive.merge(step, {"urls": [], "sentence": ""}, "api.example.com")
    assert merged == step


def test_an_archived_url_becomes_a_plan_entry_the_map_can_route():
    """The point of the source: the map has something to test, not a description."""
    from engine import registry
    from engine.sources import whattotest

    store = registry.Registry("data")
    store.reload()
    tools = store.public_tools()
    endpoints_step = {"endpoints": [], "count": 0, "with_parameters": 0,
                      "state": states.EMPTY, "sentence": "No links."}
    result = archive.discover(
        "api.example.com",
        fetch=lambda url, timeout: (_cdx("https://api.example.com/v1/search?q=1"), None),
    )
    merged = archive.merge(endpoints_step, result, "api.example.com")
    edge = {"hosts": [{"host": "api.example.com", "addresses": ["203.0.113.10"]}],
            "target_host": "api.example.com"}
    plan = whattotest.test_plan(merged, tools, edge, host="api.example.com", apex="example.com")
    assert plan["entries"], "an archived URL with a parameter should be routed to a check"
    entry = plan["entries"][0]
    assert entry["endpoint"].startswith("https://api.example.com/v1/search")
    assert entry["parameter"] in ("q", None)
    assert entry["tool_id"]


def test_common_crawl_is_tried_when_wayback_is_down():
    """One index being offline is a fact about that service, not about the target."""
    calls = []

    def fetch(url, timeout):
        calls.append(url)
        if "web.archive.org" in url:
            return "", "the archive answered 503"
        if url.endswith("collinfo.json"):
            return json.dumps([{"id": "CC-MAIN-2026-51"}, {"id": "CC-MAIN-2026-47"}]), None
        return "\n".join([
            json.dumps({"url": "https://api.example.com/v2/search?q=1", "status": "200"}),
            json.dumps({"url": "https://api.example.com/v2/items", "status": "200"}),
        ]), None

    result = archive.discover("api.example.com", fetch=fetch)
    assert result["state"] == states.ANSWERED
    assert result["source"] == "commoncrawl"
    assert result["count"] == 2
    assert [item["id"] for item in result["providers"]] == ["wayback_cdx", "commoncrawl"]
    assert any("CC-MAIN-2026-51-index" in url for url in calls)
    assert "Common Crawl" in result["sentence"]


def test_both_archives_down_says_so_rather_than_nothing_found():
    def fetch(url, timeout):
        return "", "the archive answered 503"

    result = archive.discover("api.example.com", fetch=fetch)
    assert result["state"] == states.COULD_NOT_ASK
    assert result["count"] == 0
    assert "No archive could be read" in result["sentence"]
    assert "503" in result["sentence"]


def test_common_crawl_lines_that_are_not_records_are_ignored():
    body = "not json\n" + json.dumps({"url": "https://api.example.com/a"}) + "\n{oops"
    assert archive.parse_cc_jsonl(body) == ["https://api.example.com/a"]
