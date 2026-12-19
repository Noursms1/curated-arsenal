# -*- coding: utf-8 -*-
"""The archive source: URLs recorded for a host that serves nothing to read."""
from __future__ import annotations

import json

import pytest

from engine.sources import archive, states


@pytest.fixture(autouse=True)
def _isolated_cache(tmp_path, monkeypatch):
    """Each test keeps its own answers: a cache shared between tests is a lie."""
    monkeypatch.setenv("ARSENAL_CACHE_DIR", str(tmp_path))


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
    seen = []

    def fetch(url, timeout):
        seen.append(url)
        if "web.archive.org" in url:
            return _cdx("https://api.example.com/v1/users?id=1"), None
        return "{}", None

    result = archive.discover("api.example.com", fetch=fetch)
    assert result["state"] == states.ANSWERED
    assert result["count"] == 1
    assert any("url=api.example.com/*" in url for url in seen)
    assert "Wayback" in result["sentence"]
    # Every provider was asked, not just the first one that answered.
    assert len(seen) == len(archive.PROVIDERS)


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


def test_one_archive_down_does_not_erase_the_others():
    """One index being offline is a fact about that service, not about the target."""
    calls = []

    def fetch(url, timeout):
        calls.append(url)
        if "web.archive.org" in url:
            return "", "the archive answered 503"
        if url.endswith("collinfo.json"):
            return json.dumps([{"id": "CC-MAIN-2026-51"}, {"id": "CC-MAIN-2026-47"}]), None
        if "urlscan.io" in url:
            return json.dumps({"results": [{"page": {"url": "https://api.example.com/v2/live"}}]}), None
        if "alienvault" in url:
            return "", "the archive answered 500"
        return "\n".join([
            json.dumps({"url": "https://api.example.com/v2/search?q=1", "status": "200"}),
            json.dumps({"url": "https://api.example.com/v2/items", "status": "200"}),
        ]), None

    result = archive.discover("api.example.com", fetch=fetch)
    assert result["state"] == states.ANSWERED
    assert result["source"] == "commoncrawl,urlscan"
    assert result["count"] == 3
    assert [item["id"] for item in result["providers"]] == [
        "wayback_cdx", "commoncrawl", "urlscan", "otx"]
    assert any("CC-MAIN-2026-51-index" in url for url in calls)
    assert "Common Crawl (2)" in result["sentence"]
    assert "urlscan.io (1)" in result["sentence"]
    failed = {item["id"] for item in result["providers"]
              if item["state"] == states.COULD_NOT_ASK}
    assert failed == {"wayback_cdx", "otx"}


def test_the_same_url_from_two_providers_is_one_entry():
    def fetch(url, timeout):
        if "web.archive.org" in url:
            return _cdx("https://api.example.com/a", "https://api.example.com/b"), None
        if "urlscan.io" in url:
            return json.dumps({"results": [{"page": {"url": "https://api.example.com/a"}}]}), None
        return "{}", None

    result = archive.discover("api.example.com", fetch=fetch)
    assert result["urls"] == ["https://api.example.com/a", "https://api.example.com/b"]


def test_parse_urlscan_reads_the_page_url_and_skips_rows_without_one():
    body = json.dumps({"results": [
        {"page": {"url": "https://api.example.com/x"}},
        {"page": {}},
        {"task": {"url": "https://api.example.com/y"}},
    ]})
    assert archive.parse_urlscan(body) == ["https://api.example.com/x"]
    assert archive.parse_urlscan("<html>") == []


def test_parse_otx_reads_the_url_list():
    body = json.dumps({"url_list": [{"url": "https://api.example.com/p?id=1"}]})
    assert archive.parse_otx(body) == ["https://api.example.com/p?id=1"]
    assert archive.parse_otx("") == []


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


def test_a_template_string_in_the_index_is_not_a_path():
    """An index records what the page's script left behind; that is not a route."""
    urls = [
        "https://api.example.com/'+link",
        "https://api.example.com/*",
        "https://api.example.com/v1/users?id=1",
    ]
    found = archive.entries(urls, "api.example.com")
    assert [item["value"] for item in found] == ["https://api.example.com/v1/users?id=1"]


def test_urlscan_falls_back_to_the_scans_own_requests():
    """A search lists the page scanned, not the paths it requested on this host."""

    def fetch(url, timeout):
        if url.startswith("https://urlscan.io/api/v1/search/"):
            return json.dumps({"results": [
                {"_id": "scan-1", "page": {"url": "https://somewhere-else.test/"}}]}), None
        if "scan-1" in url:
            return json.dumps({"data": {"requests": [
                {"request": {"request": {"url": "https://api.example.com/v2/items?id=7"}}},
                {"request": {"request": {"url": "https://other.test/x"}}},
            ]}}), None
        return "{}", None

    result = archive._urlscan("api.example.com", 5, 200, fetch)
    assert result["state"] == states.ANSWERED
    assert result["urls"] == ["https://api.example.com/v2/items?id=7"]


def test_a_provider_that_is_down_is_filled_from_the_answer_kept_earlier(tmp_path, monkeypatch):
    """A surface found this morning is still a lead this afternoon."""
    monkeypatch.setenv("ARSENAL_CACHE_DIR", str(tmp_path))

    def good(url, timeout):
        if "web.archive.org" in url:
            return _cdx("https://api.example.com/v1/users?id=1"), None
        return "{}", None

    first = archive.discover("api.example.com", fetch=good)
    assert first["state"] == states.ANSWERED

    down = archive.discover("api.example.com", fetch=lambda url, timeout: ("", "the archive answered 503"))
    assert down["state"] == states.ANSWERED
    assert down["count"] == 1
    wayback = next(item for item in down["providers"] if item["id"] == "wayback_cdx")
    assert wayback["cached"] is True
    assert wayback["as_of"]
    assert "503" in wayback["detail"] and "kept on" in wayback["detail"]
    assert "kept from" in down["sentence"]


def test_a_kept_answer_older_than_the_limit_is_not_used(tmp_path, monkeypatch):
    monkeypatch.setenv("ARSENAL_CACHE_DIR", str(tmp_path))
    assert archive.cache.remember("archive:wayback_cdx:old.example.com",
                                  {"urls": ["https://old.example.com/a"], "count": 1},
                                  at="2020-01-01T00:00:00+00:00")
    assert archive.cache.recall("archive:wayback_cdx:old.example.com",
                                now="2026-12-19T00:00:00+00:00") is None
    fresh = archive.cache.recall("archive:wayback_cdx:old.example.com",
                                 now="2020-01-05T00:00:00+00:00")
    assert fresh and fresh["payload"]["urls"] == ["https://old.example.com/a"]


def test_the_merged_step_names_each_source_and_its_date():
    providers = [
        {"id": "wayback_cdx", "name": "Wayback Machine", "state": states.ANSWERED,
         "count": 2, "urls": ["https://api.example.com/a"], "as_of": "2026-12-19T10:00:00+00:00",
         "cached": True},
        {"id": "otx", "name": "AlienVault OTX", "state": states.COULD_NOT_ASK,
         "count": 0, "urls": [], "detail": "403"},
    ]
    merged = archive.merge({"endpoints": [], "count": 0, "state": states.BLOCKED,
                            "sentence": "No page."},
                           {"urls": ["https://api.example.com/a"], "providers": providers},
                           "api.example.com")
    assert merged["sources"] == [{"name": "Wayback Machine", "id": "wayback_cdx",
                                  "state": states.ANSWERED, "count": 2,
                                  "as_of": "2026-12-19T10:00:00+00:00", "cached": True}]


# ------------------------------------------- the host's own API description
def _spec_body():
    return json.dumps({
        "openapi": "3.0.0",
        "servers": [{"url": "https://api.example.com/v2"}],
        "paths": {
            "/users/{id}": {"get": {"parameters": [{"name": "id", "in": "path"}]}, "delete": {}},
            "/search": {"get": {"parameters": [{"name": "q", "in": "query"}]}},
        },
    })


def test_an_api_description_gives_paths_methods_and_parameters():
    from engine.sources import endpoints as endpoints_source

    found = endpoints_source.spec_endpoints(_spec_body(), "https://api.example.com/openapi.json")
    assert [(item["method"], item["value"]) for item in found] == [
        ("GET", "https://api.example.com/v2/users/{id}"),
        ("DELETE", "https://api.example.com/v2/users/{id}"),
        ("GET", "https://api.example.com/v2/search"),
    ]
    assert found[0]["parameters"][0]["name"] == "id"
    assert found[2]["parameters"][0]["name"] == "q"
    assert found[0]["source_url"] == "https://api.example.com/openapi.json"


def test_the_spec_is_asked_before_any_archive():
    from engine.sources import endpoints as endpoints_source

    seen = []

    def fetch(url, timeout):
        seen.append(url)
        if url.endswith("/swagger.json"):
            return _spec_body(), 200, None
        return "not found", 404, None

    result = endpoints_source.from_spec("api.example.com", fetch=fetch)
    assert result["state"] == states.ANSWERED
    assert result["count"] == 3
    assert result["spec_url"].endswith("/swagger.json")
    assert seen[0].endswith("/openapi.json") and seen[1].endswith("/swagger.json")


def test_a_host_with_no_description_says_which_addresses_it_asked():
    from engine.sources import endpoints as endpoints_source

    result = endpoints_source.from_spec(
        "api.example.com", fetch=lambda url, timeout: ("{}", 200, None))
    assert result["state"] == states.EMPTY
    assert "usual addresses" in result["sentence"]
    assert len(result["asked"]) == len(endpoints_source.SPEC_PATHS)


def test_the_merged_step_says_the_routes_came_from_the_description():
    from engine.sources import endpoints as endpoints_source

    spec = endpoints_source.from_spec(
        "api.example.com", fetch=lambda url, timeout: (_spec_body(), 200, None))
    merged = endpoints_source.merge_spec(
        {"endpoints": [], "count": 0, "state": states.BLOCKED, "sentence": "No page."}, spec)
    assert merged["state"] == states.ANSWERED
    assert merged["source"] == "openapi"
    assert merged["count"] == 3
    assert merged["spec_url"].endswith("/openapi.json")
    assert merged["sources"][0]["id"] == "openapi"


# ------------------------------------------- turning a lead into an answer
def test_a_discovered_path_with_no_host_field_is_a_route_candidate():
    """An archived or spec-derived path is still a path on this host."""
    from engine.sources import endpoints as endpoints_source

    step = {"endpoints": [
        {"value": "https://api.example.com/v1/users", "method": "GET"},
        {"value": "/v2/items", "method": "GET"},
        {"value": "https://other.example.org/v1/users", "method": "GET"},
    ]}
    candidates, over = endpoints_source.route_candidates(step, "api.example.com", limit=10)
    values = [item["value"] for item in candidates]
    assert "https://api.example.com/v1/users" in values
    assert "/v2/items" in values
    assert "https://other.example.org/v1/users" not in values
    assert over == 0


def test_a_path_the_plan_wants_is_asked_about_first():
    from engine.sources import endpoints as endpoints_source

    step = {"endpoints": [
        {"value": "https://api.example.com/zzz-last", "method": "GET"},
        {"value": "https://api.example.com/aaa-first", "method": "GET"},
    ]}
    candidates, _ = endpoints_source.route_candidates(
        step, "api.example.com", limit=1, priority=["https://api.example.com/aaa-first"])
    assert [item["value"] for item in candidates] == ["https://api.example.com/aaa-first"]
