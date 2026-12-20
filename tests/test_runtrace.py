# -*- coding: utf-8 -*-
"""One line per run: same shape every time, counts only, never a value."""
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import runtrace  # noqa: E402

CASE = {
    "target": "wolt.com",
    "program": "wolt",
    "questions": {
        "reflected_input": {"verdict": "clean"},
        "open_redirect": {"verdict": "cannot_determine"},
        "secret_in_js": {"verdict": "vulnerable"},
    },
}


def test_the_line_carries_the_numbers_and_nothing_else():
    line = runtrace.run_line(CASE, source="blackbox", at="2026-12-20T21:58:12Z")
    assert line == (
        "2026-12-20T21:58:12Z target=wolt.com program=wolt source=blackbox "
        "questions=3 vulnerable=1 clean=1 cannot_determine=1 proven=1"
    )


def test_an_unknown_verdict_is_counted_as_unknown_not_dropped():
    case = {"target": "t", "questions": {"q": {"verdict": "probably"}}}
    line = runtrace.run_line(case, at="2026-12-20T00:00:00Z")
    assert "questions=1 vulnerable=0 clean=0 cannot_determine=1" in line


def test_appending_keeps_one_line_per_run(tmp_path):
    path = str(tmp_path / "trace" / "runs.txt")
    runtrace.append(path, runtrace.run_line(CASE, at="2026-12-20T21:58:12Z"))
    runtrace.append(path, runtrace.run_line(CASE, at="2026-12-20T22:10:00Z"))
    lines = open(path, encoding="utf-8").read().splitlines()
    assert len(lines) == 2
    assert all(line.startswith("2026-12-20T") for line in lines)
