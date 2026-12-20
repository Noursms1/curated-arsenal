"""The ordering's three terms, and the three states of a payout.

The rule under test is the one the parent set: a number is quoted from what the API
returned, and a gap is named rather than multiplied in as a zero.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts import program_order as po  # noqa: E402


def test_a_severity_table_is_a_stated_payout():
    policy = "## Rewards\n\n**Low ($256)**\n**Medium ($512)**\n**High ($1024)**\n**Critical ($2048)**\n"
    payout = po.stated_payout(policy)
    assert payout["stated"] is True
    assert payout["min"] == 256
    assert payout["max"] == 2048
    assert payout["severity_table_near_amounts"] is True


def test_a_range_sentence_is_a_stated_payout():
    payout = po.stated_payout("- Exposure of User Data -- the payout ranges for this bucket range from $0 to $10,000")
    assert payout["stated"] is True
    assert payout["max"] == 10000


def test_a_leaderboard_total_is_not_a_payout():
    policy = "Over _$12M_ in bounties awarded across all our H1 Bug Bounty programs since 2015!"
    payout = po.stated_payout(policy)
    assert payout["stated"] is False
    assert payout["max"] is None
    assert "none of them is tied to a bounty statement" in payout["reason"]
    assert payout["rejected_samples"]


def test_a_millions_figure_is_not_a_per_report_payout():
    policy = "We have paid $5M in bounty to date."
    payout = po.stated_payout(policy)
    assert payout["stated"] is False
    assert payout["max"] is None


def test_a_k_suffix_is_scaled_not_read_as_units():
    payout = po.stated_payout("Critical bounty: $15k for remote code execution.")
    assert payout["stated"] is True
    assert payout["max"] == 15000


def test_no_amount_at_all_says_so():
    payout = po.stated_payout("We pay for critical and high severity reports.")
    assert payout["stated"] is False
    assert payout["max"] is None
    assert "states no dollar amount" in payout["reason"]


def test_coverage_counts_a_family_once():
    # The API tools are part of the web 54; adding both would inflate a program with both.
    assert po.coverage_for(["web", "api"]) == 54
    assert po.coverage_for(["web", "source"]) == 58
    assert po.coverage_for(["network"]) == 6
    assert po.coverage_for(["other"]) == 0
    assert po.coverage_for(["mobile"]) == 0


def test_the_matrix_yields_the_sixty_five_worked_programs():
    handles = po.program_handles()
    assert len(handles) == 65
    assert len(set(handles)) == 65
    assert "fetlife" not in handles


def test_a_stated_payout_with_no_reachable_surface_stays_in_the_stated_table():
    records = [
        {"handle": "a", "payout": {"stated": True, "max": 500}, "product": 0, "reach_product": 0,
         "surface": 0, "coverage": 0, "assets_by_family": {}},
        {"handle": "b", "payout": {"stated": True, "max": 100}, "product": 500, "reach_product": 9,
         "surface": 3, "coverage": 3, "assets_by_family": {"web": 3}},
    ]
    ordering = po.order(records)
    assert [r["handle"] for r in ordering["stated_payout"]] == ["b", "a"]
    assert ordering["payout_not_stated"] == []


def test_an_unstated_payout_is_ranked_by_reach_and_never_given_a_zero():
    records = [
        {"handle": "small", "payout": {"stated": False, "max": None}, "product": None,
         "reach_product": 10, "surface": 1, "coverage": 10, "assets_by_family": {"web": 1}},
        {"handle": "big", "payout": {"stated": False, "max": None}, "product": None,
         "reach_product": 900, "surface": 15, "coverage": 60, "assets_by_family": {"web": 15}},
    ]
    ordering = po.order(records)
    assert [r["handle"] for r in ordering["payout_not_stated"]] == ["big", "small"]
    text = po.markdown(ordering, 2, [])
    assert "not stated" not in text.split("### No amount")[0].replace("not stated in the", "")
    assert "big" in text and "small" in text


def test_a_failed_read_is_reported_as_failed_not_as_clean():
    text = po.markdown({"stated_payout": [], "payout_not_stated": []}, 3, ["acme (rate limited)"])
    assert "could not be read" in text
    assert "not a clean scope" in text
