# -*- coding: utf-8 -*-
"""The register's reader: what it proves, and every way a register can be wrong.

The numbers in `data/boundaries.json` are only worth the reader behind them. These tests are
the proof the owner asked for before any row is reviewed: that the match is one-to-one, that
covered, excluded and uncovered are a partition rather than a sum that happens to add up, and
that a stale claim, a moved count, an overlap, a reasonless exclusion and a malformed file
each fail by their own name.

The last test is the live one: the committed register against the map's own enumeration of
this tree. It is the only test here that reads the repository rather than a fixture, and it is
the one that goes red the day a boundary is added without a row.
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from engine import boundaries  # noqa: E402


def occurrence(kind, path, symbol, subject, line=1):
    return {"kind": kind, "path": path, "symbol": symbol, "detail": subject, "line": line}


def claim(kind, path, symbol, subject, line=1, occurrences=None):
    row = {"kind": kind, "path": path, "symbol": symbol, "subject": subject, "line": line}
    if occurrences is not None:
        row["occurrences"] = occurrences
    return row


def register(rows, exclusions=None):
    return {"version": 1, "rows": rows, "exclusions": exclusions or []}


def row(rid, kind, subject, covers, **extra):
    document = {"id": rid, "kind": kind, "subject": subject, "covers": covers}
    document.update(extra)
    return document


# ------------------------------------------------------------------ the partition


def test_a_claim_covers_exactly_the_occurrence_it_names():
    occurrences = [occurrence("env_read", "app.py", "main", "PORT"),
                   occurrence("env_read", "app.py", "main", "VERCEL")]
    result = boundaries.match(occurrences, register([
        row("env:PORT", "env_var", "PORT", [claim("env_read", "app.py", "main", "PORT")]),
    ], [{"reason": "not a boundary", "covers": [claim("env_read", "app.py", "main", "VERCEL")]}]))
    assert result["covered"] == 1
    assert result["excluded"] == 1
    assert result["uncovered"] == 0
    assert result["partition"] is True
    assert result["problems"] == []


def test_an_occurrence_nobody_names_is_uncovered_by_name():
    occurrences = [occurrence("env_read", "app.py", "main", "PORT")]
    result = boundaries.match(occurrences, register([]))
    assert result["uncovered"] == 1
    assert result["partition"] is False
    assert [p["code"] for p in result["problems"]] == ["boundary_occurrence_uncovered"]
    assert result["problems"][0]["claim"][3] == "PORT"


def test_a_claim_that_resolves_to_nothing_is_a_stale_row():
    occurrences = [occurrence("env_read", "app.py", "main", "PORT")]
    result = boundaries.match(occurrences, register([
        row("env:PORT", "env_var", "PORT", [claim("env_read", "app.py", "main", "PORT")]),
        row("env:GONE", "env_var", "GONE", [claim("env_read", "app.py", "main", "GONE")]),
    ]))
    codes = [p["code"] for p in result["problems"]]
    assert "boundary_claim_unused" in codes
    assert result["claims_unused"] == 1
    assert result["covered"] == 1


def test_a_claim_that_stands_for_two_occurrences_must_say_so():
    occurrences = [occurrence("env_read", "app.py", "main", "ABI", line=1),
                   occurrence("env_read", "app.py", "main", "ABI", line=2)]
    silent = boundaries.match(occurrences, register([
        row("env:ABI", "env_var", "ABI", [claim("env_read", "app.py", "main", "ABI")])]))
    codes = [p["code"] for p in silent["problems"]]
    assert codes[0] == "boundary_claim_count_moved"
    assert silent["problems"][0]["declared"] == 1 and silent["problems"][0]["found"] == 2
    # a claim that does not hold covers nothing, so both occurrences come back uncovered
    assert codes.count("boundary_occurrence_uncovered") == 2
    assert silent["uncovered"] == 2

    declared = boundaries.match(occurrences, register([
        row("env:ABI", "env_var", "ABI",
            [claim("env_read", "app.py", "main", "ABI", occurrences=2)])]))
    assert declared["problems"] == []
    assert declared["covered"] == 2
    assert declared["partition"] is True


def test_a_new_read_of_a_claimed_field_is_a_case_to_review_not_a_silent_cover():
    """The defect the owner named: a second occurrence under one identity must not be free."""
    before = [occurrence("env_read", "app.py", "main", "ABI", line=1)]
    after = before + [occurrence("env_read", "app.py", "main", "ABI", line=9)]
    register_with_one = register([
        row("env:ABI", "env_var", "ABI", [claim("env_read", "app.py", "main", "ABI")])])
    assert boundaries.match(before, register_with_one)["problems"] == []
    moved = boundaries.match(after, register_with_one)
    assert moved["problems"][0]["code"] == "boundary_claim_count_moved"
    assert moved["covered"] == 0 and moved["uncovered"] == 2


def test_an_occurrence_covered_and_excluded_is_an_overlap():
    occurrences = [occurrence("job_field_read", "engine/x.py", "run_job", "target")]
    result = boundaries.match(occurrences, register([
        row("job:x:target", "job_field", "target",
            [claim("job_field_read", "engine/x.py", "run_job", "target")]),
    ], [{"reason": "a job that is not the job",
         "covers": [claim("job_field_read", "engine/x.py", "run_job", "target")]}]))
    assert result["partition"] is False
    assert [p["code"] for p in result["problems"]] == ["boundary_overlap"]


# ------------------------------------------------------------------ the exclusion


def test_an_exclusion_without_a_reason_is_refused():
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.match([occurrence("env_read", "app.py", "main", "PORT")],
                         register([], [{"covers": [claim("env_read", "app.py", "main", "PORT")]}]))
    assert "reason" in str(failure.value)


def test_an_exclusion_that_grows_or_shrinks_is_named():
    occurrences = [occurrence("job_field_read", "engine/ci_graph.py", "parse", "needs"),
                   occurrence("job_field_read", "engine/ci_graph.py", "parse", "steps")]
    result = boundaries.match(occurrences, register([], [{
        "reason": "a job that is not the job",
        "expected": 1,
        "covers": [claim("job_field_read", "engine/ci_graph.py", "parse", "needs"),
                   claim("job_field_read", "engine/ci_graph.py", "parse", "steps")],
    }]))
    assert [p["code"] for p in result["problems"]] == ["boundary_exclusion_count_moved"]
    assert result["problems"][0]["expected"] == 1
    assert result["problems"][0]["found"] == 2


# ------------------------------------------------------------------ the file


def test_a_row_that_claims_a_kind_it_is_not_is_refused(tmp_path):
    path = tmp_path / "boundaries.json"
    path.write_text(
        '{"rows": [{"id": "env:X", "kind": "env_var", "subject": "X", "covers": '
        '[{"kind": "child_process", "path": "app.py", "symbol": "f", "subject": "X"}]}]}',
        encoding="utf-8")
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load(str(path))
    assert "claims a child_process" in str(failure.value)


def test_a_register_that_is_not_json_is_reported_not_raised_at_the_caller(tmp_path):
    path = tmp_path / "boundaries.json"
    path.write_text("{not json", encoding="utf-8")
    result = boundaries.report(str(path), [occurrence("env_read", "app.py", "main", "PORT")])
    assert result["problems"][0]["code"] == "boundary_register_malformed"
    assert result["covered"] == 0 and result["uncovered"] == 0


def test_a_row_with_no_cover_is_refused(tmp_path):
    path = tmp_path / "boundaries.json"
    path.write_text('{"rows": [{"id": "env:X", "kind": "env_var", "subject": "X", "covers": []}]}',
                    encoding="utf-8")
    with pytest.raises(boundaries.RegisterError):
        boundaries.load(str(path))


# ------------------------------------------------------------------ the live register


def test_the_committed_register_partitions_this_tree():
    """The one test here that reads the repository: a boundary without a row turns it red."""
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import impact_map

    document, _mapping = impact_map.build()
    occurrences = document["occurrences_detail"]
    result = boundaries.report(os.path.join(ROOT, "data", "boundaries.json"), occurrences)

    assert result["problems"] == [], [p["code"] for p in result["problems"]][:5]
    assert result["partition"] is True
    assert result["claims"] == result["claims_used"]
    assert result["uncovered"] == 0
    assert result["excluded"] == 18
    assert result["boundary_occurrences"] == result["covered"] + result["excluded"]
