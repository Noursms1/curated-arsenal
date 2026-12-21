"""The precision baseline is frozen: the numbers move only by a new measurement.

A baseline that lives in prose drifts the moment someone edits a sentence. Here the numbers live in
the generated case file, and this test pins them, pins the corpus they came from, and pins the one
sentence the owner approved for the release note so it cannot be quietly strengthened.
"""

import json
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

CASE = os.path.join(ROOT, "cases", "discourse-secret-precision.json")
PATHS = os.path.join(ROOT, "cases", "discourse-flagged-paths.txt")
SECRETS_DOC = os.path.join(ROOT, "docs", "SECRETS.md")
POSITIVE = os.path.join(ROOT, "cases", "secret-positive-cases.json")

APPROVED = (
    "Blackbox Secret Detection now rejects all previously identified false positives across the "
    "tested corpus while preserving recognition of validated provider-specific credential patterns. "
    "Recall remains unmeasured due to the absence of live credentials in the evaluation corpus."
)


def _case():
    return json.load(open(CASE))


def test_the_two_measured_numbers_are_the_frozen_ones():
    case = _case()
    excerpt = case["measure_excerpt"]
    files = case["measure_file_lines"]
    assert excerpt["lines"] == 1792, excerpt["lines"]
    assert excerpt["accepted"] == 0, excerpt["accepted"]
    assert files["word_match_lines"] == 7034, files["word_match_lines"]
    assert files["accepted"] == 0, files["accepted"]


def test_both_measures_carry_a_reason_breakdown():
    """A refusal without a reason is a number a reviewer cannot argue with."""
    case = _case()
    assert case["measure_excerpt"]["refusal_reasons"], "the reported entries have no reason breakdown"
    assert case["measure_file_lines"]["refusal_reasons"], "the word-match lines have no breakdown"


def test_the_corpus_is_pinned_in_the_tree():
    case = _case()
    assert case["repo_commit"].startswith("ac3633b9"), case["repo_commit"]
    assert os.path.exists(PATHS), "the flagged path list is not committed, so the number is not re-derivable"
    listed = [line for line in open(PATHS).read().split("\n") if line.strip()]
    assert len(listed) == case["measure_file_lines"]["paths"], (len(listed), case["measure_file_lines"]["paths"])


def test_the_approved_release_sentence_is_verbatim_where_the_product_states_its_capability():
    """Blockquote markers are formatting, not wording: strip them, then require the exact sentence."""
    lines = [line.lstrip("> ").rstrip() for line in open(SECRETS_DOC).read().split("\n")]
    text = " ".join(" ".join(lines).split())
    assert APPROVED in text, "the approved wording is missing or was altered"


def test_the_accept_side_is_measured_with_both_errors_counted_separately():
    """One aggregate score hides the trade: a detector that refuses everything scores no false
    positives and misses every credential. Each category must carry both sides, and both errors are
    reported per category."""
    case = json.load(open(POSITIVE))
    assert case["totals"]["false_positives"] == 0, case["totals"]
    assert case["totals"]["false_negatives"] == 0, case["totals"]
    for name, row in case["categories"].items():
        assert row["positives"] > 0 and row["negatives"] > 0, "%s has only one side" % name
        assert "false_positives" in row and "false_negatives" in row, name
    assert "measures the parser, not the world" in case["limit"]
