# -*- coding: utf-8 -*-
"""Surface selection: the scope in, ranked hosts out, and what each one is worth."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import surface  # noqa: E402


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
