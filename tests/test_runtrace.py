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
        "questions=3 vulnerable=1 clean=1 cannot_determine=1 proven=1 "
        "clean_on_application=0 clean_on_manufactured=0 clean_on_unlabelled=1"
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


def test_a_clean_on_a_manufactured_probe_is_not_counted_as_a_clean_on_the_app():
    case = {"target": "t", "questions": {
        "real": {"verdict": "clean", "surface": "application"},
        "invented": {"verdict": "clean", "surface": "manufactured"},
        "old": {"verdict": "clean"},
        "unknown": {"verdict": "cannot_determine", "surface": "application"},
    }}
    line = runtrace.run_line(case, at="2026-12-20T00:00:00Z")
    assert "clean=3" in line
    assert "clean_on_application=1 clean_on_manufactured=1 clean_on_unlabelled=1" in line


def test_the_line_names_the_parameter_it_asked_and_never_its_value():
    case = {"target": "https://id.example.com/oauth/authorize?client_id=abc&secret=deadbeef&state=",
            "questions": {}}
    line = runtrace.run_line(case, at="2026-12-20T00:00:00Z")
    assert "target=id.example.com" in line
    assert "path=/oauth/authorize" in line
    assert "params=client_id,secret,state" in line
    assert "deadbeef" not in line, "a query value is not a count or an identifier"
