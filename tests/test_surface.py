# -*- coding: utf-8 -*-
"""Surface selection: the scope in, ranked hosts out, and what each one is worth."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import surface  # noqa: E402

ELIGIBILITY = {
    "reader": "scan_eligibility/1",
    "handle": "acme",
    "verdict": "allowed",
    "reason": "allowed",
    "note": "",
    "unknown": [],
    "evidence": {},
}



def test_a_wildcard_is_reduced_to_its_apex_and_duplicates_collapse():
    ranked = surface.rank_hosts(["*.wolt.com", "wolt.com", "https://wolt.com/en/"])
    assert [row["host"] for row in ranked] == ["wolt.com"]


def test_a_host_that_takes_a_parameter_outranks_a_marketing_page():
    ranked = surface.rank_hosts(["www.example.com", "search.example.com", "api.example.com"])
    order = [row["host"] for row in ranked]
    assert order[0] == "search.example.com"
    assert order.index("api.example.com") < order.index("www.example.com")


def test_a_login_host_is_ranked_as_identity():
    role, score = surface.role_of("login.delen.be")
    assert role == "identity" and score > 0


def test_a_label_that_only_contains_a_needle_is_not_that_role():
    """capital.com contains "api" but is not an API host."""
    assert surface.role_of("capital.com")[0] != "api"
    assert surface.role_of("api.capital.com")[0] == "api"


def test_parameters_come_back_most_common_first():
    urls = ["https://x.test/?a=1&b=2", "https://x.test/?a=3", "https://x.test/?a=4&c=5"]
    assert surface.parameters_of(urls) == ["a", "b", "c"]


def test_a_host_with_no_archived_parameter_is_named_that_way_not_run_against():
    result = surface.surface(["www.example.com"], fetch=lambda host: [])
    row = result["hosts"][0]
    assert row["outcome"] == surface.NO_ARCHIVE
    assert result["reachable"] == []
    assert "not run against" in result["sentence"]


def test_a_host_the_archive_cannot_answer_for_is_unknown_not_empty():
    def broken(host):
        raise RuntimeError("CDX answered 503")

    result = surface.surface(["api.example.com"], fetch=broken)
    row = result["hosts"][0]
    assert row["outcome"] == surface.ARCHIVE_UNAVAILABLE
    assert "unknown, not empty" in row["meaning"]


def test_a_host_with_an_archived_parameter_is_reachable_and_says_which():
    def fetch(host):
        return ["https://%s/search?q=1" % host, "https://%s/search?q=2&page=3" % host]

    result = surface.surface(["www.example.com"], fetch=fetch)
    row = result["hosts"][0]
    assert row["outcome"] == surface.FOUND
    assert row["parameters"][:2] == ["q", "page"]
    assert row["example"].startswith("https://www.example.com/search?q=1")
    assert len(result["reachable"]) == 1


def test_the_limit_is_respected_and_the_rest_are_named_not_dropped():
    assets = ["h%d.example.com" % i for i in range(12)]
    asked = []

    def fetch(host):
        asked.append(host)
        return []

    result = surface.surface(assets, fetch=fetch, limit=5)
    assert len(asked) == 5
    assert len(result["not_examined"]) == 7
    assert "left unexamined at the limit" in result["sentence"]


def test_an_empty_scope_says_so():
    assert surface.surface([], fetch=lambda host: [])["sentence"] == "The scope lists no host to ask."


def test_entries_ask_every_host_the_cors_question_and_use_archived_parameters():
    result = surface.surface(["www.example.com", "api.example.com"],
                             fetch=lambda host: ["https://%s/x?url=1&q=2" % host])
    entries = surface.entries_for(result)
    tools = [(entry["tool_id"], entry["host"], entry["parameter"]) for entry in entries]
    assert ("cors_misconfig_probe", "www.example.com", None) in tools
    assert ("cors_misconfig_probe", "api.example.com", None) in tools
    assert ("xss_reflected", "www.example.com", "url") in tools
    assert ("open_redirect_advanced_30_bypass_payload", "www.example.com", "url") in tools
    assert ("xss_reflected", "www.example.com", "q") in tools
    assert not [t for t in tools if t[0] == "open_redirect_advanced_30_bypass_payload" and t[2] == "q"]


def test_a_host_with_no_archived_parameter_gets_only_the_cors_entry():
    result = surface.surface(["www.example.com"], fetch=lambda host: [])
    entries = surface.entries_for(result)
    assert [entry["tool_id"] for entry in entries] == ["cors_misconfig_probe"]


def test_the_plan_is_built_from_the_surface_when_no_map_entries_exist(profile, ):
    from engine import pipeline, registry

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    report = {"host": "search.example.com", "apex": "example.com",
              "assets": ["www.example.com", "search.example.com"],
              "surface_fetch": lambda host: ["https://%s/find?q=1" % host] if "search" in host else []}
    planned = pipeline.plan(report, registry.Registry(os.path.join(root, "data")).tools,
                            max_checks=6, max_requests=40, per_host_per_minute=20,
                            detection_only=True, profile=profile, eligibility=ELIGIBILITY)
    assert "surface" in planned
    assert planned["surface"]["reachable"], "search.example.com should be reachable"
    tools = {check["tool_id"] for check in planned["checks"]}
    skipped = {item["tool_id"] for item in planned["skipped"]}
    assert "xss_reflected" in tools
    assert "cors_misconfig_probe" in tools or "cors_misconfig_probe" in skipped


def test_a_surface_becomes_one_run_per_host():
    result = surface.surface(["www.example.com", "api.example.com"],
                             fetch=lambda host: ["https://%s/x?q=1" % host])
    runs = surface.runs_for(result)
    assert [run["host"] for run in runs] == ["api.example.com", "www.example.com"]
    for run in runs:
        assert {entry["host"] for entry in run["entries"]} == {run["host"]}
        assert run["entries"], "a run with no entries is not a run"
