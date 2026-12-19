# -*- coding: utf-8 -*-
"""The comparer: a baseline against a mutated response, in numbers.

Every test here builds the two response records by hand, so the signals are
checked against known answers rather than against a live site.
"""
from __future__ import annotations

from engine import compare


def _response(status=200, body="hello world", headers=None, elapsed=100, length=None):
    return {
        "status": status,
        "body": body,
        "length": len(body.encode("utf-8")) if length is None else length,
        "headers": headers if headers is not None else {"content-type": "text/html"},
        "elapsed_ms": elapsed,
    }


def test_an_identical_answer_is_no_difference():
    result = compare.compare(_response(), _response())
    assert result["changed"] is False
    assert result["signals"] == []
    assert "no difference" in result["sentence"]


def test_a_page_that_only_changes_its_nonce_is_not_a_difference():
    """A timestamp or a request id is not evidence; leaving it in makes every
    comparison look different and the signal worthless."""
    left = _response(body="session 1712345678 opened at 08:13:37")
    right = _response(body="session 1799999999 opened at 09:44:02",
                      headers={"content-type": "text/html", "date": "Sat, 19 Dec 2026"})
    result = compare.compare(left, right)
    assert result["changed"] is False, result["signals"]
    assert result["similarity"] == 1.0

    # A word that really changed is a change, and says so.
    other = compare.compare(_response(body="status: active"), _response(body="status: blocked"))
    assert other["changed"] is True


def test_a_payload_marker_that_comes_back_is_the_strongest_signal():
    base = _response(body="<html>nothing here</html>")
    mutated = _response(body="<html>nothing here zqxjkv9137</html>")
    result = compare.compare(base, mutated, marker="zqxjkv9137", label="zqxjkv9137")
    assert result["marker_returned"] is True
    assert "reached the response" in result["sentence"]
    assert compare.verdict(result)["state"] == "proven"
    assert compare.verdict(result)["severity"] == "high"


def test_a_boolean_blind_pair_shows_up_as_a_length_difference():
    """Two payloads that a boolean condition treats differently are provable
    when their bodies differ by more than the baseline's noise."""
    true_case = _response(body="Welcome back, user 1001. Your dashboard has 3 items.")
    false_case = _response(body="No account matches that identifier.")
    result = compare.compare(true_case, false_case)
    assert result["changed"] is True
    assert any("body" in signal for signal in result["signals"])
    assert result["similarity"] < compare.SIMILARITY_CHANGED


def test_a_status_change_is_recorded_on_its_own():
    result = compare.compare(_response(status=200), _response(status=403))
    assert result["status"] == {"baseline": 200, "mutated": 403}
    assert any(signal.startswith("status 200 -> 403") for signal in result["signals"])


def test_headers_that_appear_vanish_or_change_are_named():
    base = _response(headers={"content-type": "text/html", "x-frame-options": "DENY"})
    mutated = _response(headers={"content-type": "application/json", "x-debug": "1"})
    result = compare.compare(base, mutated)
    assert result["headers"]["appeared"] == ["x-debug"]
    assert result["headers"]["vanished"] == ["x-frame-options"]
    assert result["headers"]["changed"] == ["content-type"]


def test_volatile_headers_are_ignored():
    base = _response(headers={"content-type": "text/html", "date": "Sat, 19 Dec 2026"})
    mutated = _response(headers={"content-type": "text/html", "date": "Sun, 20 Dec 2026",
                                 "etag": "abc"})
    assert compare.compare(base, mutated)["changed"] is False


def test_a_slow_payload_is_a_timing_signal_and_a_quick_one_is_not():
    slow = compare.compare(_response(elapsed=100), _response(elapsed=900))
    assert slow["timing"]["outside_baseline"] is True
    assert any(signal.startswith("timing") for signal in slow["signals"])

    quick = compare.compare(_response(elapsed=100), _response(elapsed=180))
    assert quick["timing"]["outside_baseline"] is False


def test_a_whole_run_names_how_many_payloads_moved_something():
    baseline = _response(body="search results: none")
    attempts = [
        {"payload": "zqxjkv9137", "response": _response(body="search results: none zqxjkv9137")},
        {"payload": "' AND '1'='2", "response": _response(body="search results: none")},
        {"payload": "<script>", "response": _response(body="search results: none", status=500)},
    ]
    out = compare.run(baseline, attempts)
    assert out["counts"] == {"payloads": 3, "changed": 2, "marker_returned": 1}
    assert "1 of 3 payload(s) came back in the response" in out["sentence"]


def test_a_run_that_moved_nothing_says_so_plainly():
    baseline = _response(body="nothing")
    attempts = [{"payload": "a", "response": _response(body="nothing")}]
    out = compare.run(baseline, attempts)
    assert out["counts"]["changed"] == 0
    assert "none of the 1 payload(s) changed the response" in out["sentence"]
    assert compare.verdict(out["comparisons"][0])["state"] == "same"
