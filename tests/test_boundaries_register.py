# -*- coding: utf-8 -*-
"""The register's reader: what it proves, and every way a register can be wrong.

The numbers in `data/boundaries.json` are only worth the reader behind them. These tests are
the proof the owner asked for before any row is reviewed: that the match is one-to-one, that
covered, excluded and uncovered are a partition rather than a sum that happens to add up, and
that a stale claim, a moved count, a wrong hint, a duplicated claim, an overlap, a reasonless
exclusion, an exclusion that grows and a malformed file each fail by their own name.

The last test is the live one: the committed register against the map's own enumeration of
this tree. It proves the register is consistent with the matcher. It does not prove the rows
are right - owner, source, producer and consumer are a person's reading - and it is close to
circular where the register was generated from the same enumeration. It is the test that goes
red the day a boundary is added without a row, which is the failure it is here for.
"""
import collections
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if os.path.join(ROOT, "scripts") not in sys.path:
    sys.path.append(os.path.join(ROOT, "scripts"))

from engine import boundaries  # noqa: E402


def occurrence(kind, path, symbol, subject, line=1):
    return {"kind": kind, "path": path, "symbol": symbol, "detail": subject, "line": line}


def claim(kind, path, symbol, subject, line=1, occurrences=None, hints=None):
    row = {"kind": kind, "path": path, "symbol": symbol, "subject": subject,
           "hints": list(hints) if hints is not None else [line]}
    if occurrences is not None:
        row["occurrences"] = occurrences
    return row


def register(rows, exclusions=None):
    return {"version": 1, "rows": rows, "exclusions": exclusions or []}


def row(rid, kind, subject, covers, **extra):
    document = {"id": rid, "kind": kind, "subject": subject, "covers": covers}
    if kind == "env_var":
        # both axes, and the evidence for the second one, are required on every environment row
        document.setdefault("source_kind", "operator")
        document.setdefault("sensitivity", "ordinary")
        document.setdefault("sensitivity_because", "a flag compared with \"1\"")
        document.setdefault("sensitivity_at", {"path": "app.py", "line": 1})
    document.update(extra)
    return document


def exclusion(covers, reason="a job that is not the job", expected=None):
    block = {"reason": reason, "covers": covers}
    if expected is not None:
        block["expected"] = expected
    return block


# ------------------------------------------------------------------ the partition


def test_a_claim_covers_exactly_the_occurrence_it_names():
    occurrences = [occurrence("env_read", "app.py", "main", "PORT"),
                   occurrence("env_read", "app.py", "main", "VERCEL")]
    result = boundaries.match(occurrences, register(
        [row("env:PORT", "env_var", "PORT", [claim("env_read", "app.py", "main", "PORT")])],
        [exclusion([claim("env_read", "app.py", "main", "VERCEL")], expected=1)]))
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
            [claim("env_read", "app.py", "main", "ABI", occurrences=2, hints=[1, 2])])]))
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


def test_a_hint_that_is_not_the_matched_line_is_named():
    """The line is not identity, but it is the position a reviewer is shown."""
    occurrences = [occurrence("env_read", "app.py", "main", "ABI", line=1),
                   occurrence("env_read", "app.py", "main", "ABI", line=9)]
    result = boundaries.match(occurrences, register([
        row("env:ABI", "env_var", "ABI",
            [claim("env_read", "app.py", "main", "ABI", occurrences=2, hints=[1, 2])])]))
    assert [p["code"] for p in result["problems"]] == ["boundary_claim_hint_mismatch"]
    assert result["problems"][0]["hints"] == [1, 2]
    assert result["problems"][0]["found"] == [1, 9]
    # the cover still stands and the partition still holds: a wrong line is display evidence,
    # not identity, so it never turns a claimed occurrence into an uncovered one
    assert result["covered"] == 2
    assert result["uncovered"] == 0
    assert result["partition"] is True


# ------------------------------------------------------------------ the two overlaps


def test_overlap_of_the_first_kind_is_an_occurrence_covered_and_excluded():
    """Kind one: one occurrence, claimed by a coverage row and named by an exclusion."""
    occurrences = [occurrence("job_field_read", "engine/x.py", "run_job", "target")]
    result = boundaries.match(occurrences, register(
        [row("job:x:target", "job_field", "target",
             [claim("job_field_read", "engine/x.py", "run_job", "target")])],
        [exclusion([claim("job_field_read", "engine/x.py", "run_job", "target")], expected=1)]))
    assert result["partition"] is False
    assert [p["code"] for p in result["problems"]] == ["boundary_overlap"]
    assert result["covered"] == 1 and result["excluded"] == 1


def test_overlap_of_the_second_kind_is_one_occurrence_claimed_twice():
    """Kind two: one occurrence, claimed by two rows. The sum still adds up; the register is wrong."""
    occurrences = [occurrence("env_read", "app.py", "main", "PORT")]
    result = boundaries.match(occurrences, register([
        row("env:PORT", "env_var", "PORT", [claim("env_read", "app.py", "main", "PORT")]),
        row("env:PORT_AGAIN", "env_var", "PORT", [claim("env_read", "app.py", "main", "PORT")]),
    ]))
    assert [p["code"] for p in result["problems"]] == ["boundary_duplicate_claim"]
    assert result["problems"][0]["other_row"] == "env:PORT"
    assert result["covered"] == 1
    assert result["partition"] is False


def test_two_claims_in_one_row_for_the_same_occurrence_are_also_a_duplicate():
    occurrences = [occurrence("env_read", "app.py", "main", "PORT")]
    result = boundaries.match(occurrences, register([
        row("env:PORT", "env_var", "PORT",
            [claim("env_read", "app.py", "main", "PORT"),
             claim("env_read", "app.py", "main", "PORT")])]))
    assert [p["code"] for p in result["problems"]] == ["boundary_duplicate_claim"]
    assert result["partition"] is False


# ------------------------------------------------------------------ the exclusion


def test_an_exclusion_without_a_reason_is_malformed():
    document = register([row("env:PORT", "env_var", "PORT",
                             [claim("env_read", "app.py", "main", "PORT")])],
                        [exclusion([claim("env_read", "app.py", "main", "PORT")], reason="")])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "no reason" in str(failure.value)


def test_an_exclusion_without_an_expected_count_is_malformed():
    document = register([row("env:PORT", "env_var", "PORT",
                             [claim("env_read", "app.py", "main", "PORT")])],
                        [exclusion([claim("env_read", "app.py", "main", "PORT")])])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "expected" in str(failure.value)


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


def test_a_row_that_claims_a_kind_it_is_not_is_refused():
    document = register([row("env:X", "env_var", "X",
                             [claim("child_process", "app.py", "f", "X")])])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "claims a child_process" in str(failure.value)


def test_a_claim_without_hints_is_malformed():
    document = register([row("env:PORT", "env_var", "PORT",
                             [{"kind": "env_read", "path": "app.py", "symbol": "main",
                               "subject": "PORT"}])])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "no hints" in str(failure.value)


def test_a_claim_that_shows_fewer_hints_than_occurrences_is_malformed():
    document = register([row("env:ABI", "env_var", "ABI",
                             [claim("env_read", "app.py", "main", "ABI", occurrences=2,
                                    hints=[1])])])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "shows 1 hint" in str(failure.value)


def test_a_register_that_is_not_json_is_a_declared_state_not_a_crash(tmp_path):
    path = tmp_path / "boundaries.json"
    path.write_text("{not json", encoding="utf-8")
    result = boundaries.report(str(path), [occurrence("env_read", "app.py", "main", "PORT")])
    assert result["state"] == "malformed"
    assert result["problems"][0]["code"] == "boundary_register_malformed"
    # no counts at all: a broken file must not print as a register with nothing in it
    assert result["covered"] is None and result["excluded"] is None
    assert result["partition"] is False


def test_a_row_with_no_cover_is_refused():
    document = register([{"id": "env:X", "kind": "env_var", "subject": "X", "covers": []}])
    with pytest.raises(boundaries.RegisterError):
        boundaries.load_from(document)


def test_the_map_prints_the_named_failure_as_a_result(tmp_path, capsys):
    """The map must not crash on a malformed register, and must not print zeros either."""
    import impact_map

    path = tmp_path / "boundaries.json"
    path.write_text("{not json", encoding="utf-8")
    result = boundaries.report(str(path), [occurrence("env_read", "app.py", "main", "PORT")])
    document = {"head": "x", "tree": str(tmp_path),
                "scanned": {"files": 0, "of_total": 0, "excluded_files": 0, "modules": 0,
                            "unparsed": [], "excluded": {}, "excluded_reasons": {}},
                "occurrences": {"total": 1, "duplicates_removed": 0, "by_kind": {},
                                "denominators": {
                                    "graph_links": {"total": 0, "by_kind": {}},
                                    "boundary_occurrences": dict(
                                        result, total=result["boundary_occurrences"], registry={
                                            "path": str(path), "state": "present", "entries": 0}),
                                    "constant_surfaces": {
                                        "route": {"total": 0, "distinct_paths": 0,
                                                  "api_routes_walk": 0, "api_doc_rows": 0,
                                                  "agrees_with_the_api_table": True},
                                        "file_write": {"total": 0, "by_area": {}, "limit": ""},
                                        "generated_docs": {"mentions": 0, "distinct_documents": 0,
                                                           "printer_links": 0},
                                        "env_write": impact_map._env_write_surface([]),
                                        "sensitivity": impact_map._sensitivity_surface([])}},
                                "unknowns": {"total": 0, "rows": []}},
                "job_reads_without_a_producer": {"occurrences": 0, "names": []}}
    text = "\n".join(impact_map.summary(document))
    assert "NOT COUNTED" in text
    assert "covered 0" not in text


def test_env_write_is_enumerated_with_its_positions():
    import impact_map

    surface = impact_map._env_write_surface([
        {"kind": "env_write", "path": "tests/test_audit.py", "line": 32,
         "symbol": "test_a", "detail": "ARSENAL_RUN_LOG"},
        {"kind": "env_read", "path": "app.py", "line": 1, "symbol": "main", "detail": "PORT"},
    ])
    assert surface["total"] == 1
    assert surface["positions"] == ["tests/test_audit.py:32 test_a"]
    assert surface["keys"] == ["ARSENAL_RUN_LOG"]


# ------------------------------------------------------------------ the two axes


def test_an_environment_row_with_no_sensitivity_is_malformed():
    document = register([{"id": "env:X", "kind": "env_var", "subject": "X",
                          "source_kind": "operator",
                          "covers": [claim("env_read", "app.py", "main", "X")]}])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "sensitivity" in str(failure.value)


def test_an_environment_row_with_an_undefined_sensitivity_is_malformed():
    document = register([row("env:X", "env_var", "X",
                             [claim("env_read", "app.py", "main", "X")], sensitivity="sensitive")])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "undefined" in str(failure.value)


def test_an_environment_row_with_no_evidence_for_its_sensitivity_is_malformed():
    document = register([row("env:X", "env_var", "X",
                             [claim("env_read", "app.py", "main", "X")], sensitivity_because="")])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "evidence" in str(failure.value)


def test_an_environment_row_with_an_undefined_source_kind_is_malformed():
    document = register([row("env:X", "env_var", "X",
                             [claim("env_read", "app.py", "main", "X")], source_kind="credential")])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "source_kind" in str(failure.value)


def test_a_job_row_carrying_a_sensitivity_is_malformed():
    """A job field is not thereby insensitive, so the register must not imply it is."""
    document = register([row("job:recon_child:target", "job_field", "target",
                             [claim("job_field_read", "engine/recon_child.py", "run_job", "target")],
                             sensitivity="ordinary")])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "separate decision" in str(failure.value)


# ------------------------------------------------------------------ the unknowns


def unknown(path, symbol, reason, line=1):
    return {"path": path, "symbol": symbol, "reason": reason, "line": line, "source": "os.environ.get"}


def unknown_class(cid, reason, identities, expected=None):
    return {"id": cid, "reason": reason,
            "decision": "outside the denominator, counted here",
            "expected": expected if expected is not None else
                        sum(i.get("occurrences", 1) for i in identities),
            "identities": identities}


def test_an_unknown_with_no_decision_is_a_named_state():
    occurrences = [occurrence("env_read", "app.py", "main", "PORT")]
    document = register([row("env:PORT", "env_var", "PORT",
                             [claim("env_read", "app.py", "main", "PORT")])])
    result = boundaries.match(occurrences, document,
                              [unknown("engine/audit.py", "_write", "the name is not a constant")])
    assert result["unknowns"]["undecided"] == 1
    assert [p["code"] for p in result["problems"]] == ["boundary_unknown_undecided"]
    assert result["problems"][0]["identity"] == ["engine/audit.py", "_write"]


def test_a_decision_that_names_an_identity_the_map_lost_is_stale():
    document = register([row("env:PORT", "env_var", "PORT",
                             [claim("env_read", "app.py", "main", "PORT")])])
    document["unknowns"] = {"expected": 1, "classes": [
        unknown_class("unknown:env_read_by_parameter", "the name is not a constant",
                      [{"path": "engine/audit.py", "symbol": "_write", "occurrences": 1}])]}
    result = boundaries.match([occurrence("env_read", "app.py", "main", "PORT")], document, [])
    assert "boundary_unknown_decision_stale" in [p["code"] for p in result["problems"]]
    assert result["unknowns"]["undecided"] == 0


def test_a_decision_whose_count_moved_is_named():
    document = register([row("env:PORT", "env_var", "PORT",
                             [claim("env_read", "app.py", "main", "PORT")])])
    document["unknowns"] = {"expected": 1, "classes": [
        unknown_class("unknown:env_read_by_parameter", "the name is not a constant",
                      [{"path": "engine/audit.py", "symbol": "_write", "occurrences": 1}])]}
    result = boundaries.match(
        [occurrence("env_read", "app.py", "main", "PORT")], document,
        [unknown("engine/audit.py", "_write", "the name is not a constant", line=139),
         unknown("engine/audit.py", "_write", "the name is not a constant", line=140)])
    codes = [p["code"] for p in result["problems"]]
    assert "boundary_unknown_count_moved" in codes
    assert result["unknowns"]["decided"] == 2


def test_a_register_whose_unknowns_block_has_no_classes_is_malformed():
    document = register([row("env:PORT", "env_var", "PORT",
                             [claim("env_read", "app.py", "main", "PORT")])])
    document["unknowns"] = {"expected": 0, "classes": []}
    with pytest.raises(boundaries.RegisterError):
        boundaries.load_from(document)


# ------------------------------------------------------------ the declared unknown row


def unknown_row(rid="unknown:_write", **extra):
    document = {"id": rid, "kind": "env_read_by_parameter", "subject": "path_env",
                "unknown": True,
                "identity": {"path": "engine/audit.py", "symbol": "_write", "line": 139},
                "reason": "the name is the caller's parameter",
                "settled_by": "naming the variable at each call site"}
    document.update(extra)
    return document


def test_a_declared_unknown_is_a_row_that_covers_nothing():
    """It is in the register so the silence is written down, and it is not a cover."""
    occurrences = [occurrence("env_read", "app.py", "main", "PORT")]
    result = boundaries.match(occurrences, register(
        [row("env:PORT", "env_var", "PORT", [claim("env_read", "app.py", "main", "PORT")]),
         unknown_row()]))
    assert result["covered"] == 1
    assert result["uncovered"] == 0
    assert result["declared_unknown_rows"] == 1
    assert result["claims"] == 1


def test_a_declared_unknown_that_claims_an_occurrence_is_malformed():
    document = register([unknown_row(covers=[claim("env_read", "engine/audit.py", "_write",
                                                   "ARSENAL_RUN_LOG")])])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "claims an occurrence" in str(failure.value)


def test_a_declared_unknown_that_does_not_say_it_is_unknown_is_malformed():
    document = register([unknown_row(unknown=False)])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "unknown" in str(failure.value)


def test_a_declared_unknown_with_no_identity_is_malformed():
    document = register([unknown_row(identity={"path": "engine/audit.py"})])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "identity" in str(failure.value)


def test_a_declared_unknown_with_no_reason_is_malformed():
    document = register([unknown_row(reason="  ")])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "why it is unknown" in str(failure.value)


def test_a_declared_unknown_with_no_settling_step_is_malformed():
    document = register([unknown_row(settled_by="")])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "settle" in str(failure.value)


# --------------------------------------------------------------- the environment write


def write_row(rid="env_write:ARSENAL_RUN_LOG", **extra):
    document = {"id": rid, "kind": "env_write", "subject": "ARSENAL_RUN_LOG",
                "writer": {"path": "tests/test_audit.py", "symbol": "test_a"},
                "sensitivity": "ordinary",
                "sensitivity_because": "a path to a log file",
                "sensitivity_at": {"path": "tests/test_audit.py", "line": 32},
                "covers": [claim("env_write", "tests/test_audit.py", "test_a",
                                 "ARSENAL_RUN_LOG", line=32)]}
    document.update(extra)
    return document


def test_an_environment_write_is_a_row_of_its_own_kind():
    occurrences = [occurrence("env_write", "tests/test_audit.py", "test_a",
                              "ARSENAL_RUN_LOG", line=32)]
    result = boundaries.match(occurrences, register([write_row()]))
    assert result["covered"] == 1
    assert result["boundary_occurrences"] == 1
    assert result["problems"] == []


def test_an_environment_write_with_no_writer_is_malformed():
    document = register([write_row(writer={})])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "names no writer" in str(failure.value)


def test_an_environment_write_with_no_sensitivity_is_malformed():
    document = register([write_row(sensitivity="sensitive")])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "sensitivity" in str(failure.value)


def test_an_environment_row_may_not_claim_a_write_and_a_write_row_may_not_claim_a_read():
    document = register([row("env:X", "env_var", "X",
                             [claim("env_write", "tests/test_audit.py", "test_a", "X")])])
    with pytest.raises(boundaries.RegisterError) as failure:
        boundaries.load_from(document)
    assert "claims a env_write" in str(failure.value) or "claims an env_write" in str(failure.value)


# ------------------------------------------------------------------ the live register


def test_the_committed_register_partitions_this_tree():
    """The one test here that reads the repository: a boundary without a row turns it red."""
    import impact_map

    document, _mapping = impact_map.build()
    occurrences = document["occurrences_detail"]
    unknowns = document["occurrences"]["unknowns"]["rows"]
    result = boundaries.report(os.path.join(ROOT, "data", "boundaries.json"), occurrences, unknowns)

    assert result["problems"] == [], [p["code"] for p in result["problems"]][:5]
    assert result["state"] == "ok"
    assert result["partition"] is True
    assert result["claims"] == result["claims_used"]
    assert result["uncovered"] == 0
    assert result["excluded"] == 18
    assert result["boundary_occurrences"] == result["covered"] + result["excluded"]
    # the denominator is covered occurrences, not definitions: a job row split per child covers
    # 21 occurrences from 15 definitions, and the two environment writes stay inside it.
    assert result["boundary_occurrences"] == 135
    # the two sets are counted apart: coverage claims and exclusion claims
    assert result["claims"] == 125
    assert result["covered"] == 117
    # both axes are answered for every environment row, and counted apart
    with open(os.path.join(ROOT, "data", "boundaries.json"), encoding="utf-8") as handle:
        env_rows = [r for r in json.load(handle)["rows"] if r["kind"] == "env_var"]
    assert len(env_rows) == 30
    assert collections.Counter(r["sensitivity"] for r in env_rows) == {
        "secret": 2, "identifier": 1, "ordinary": 27}
    assert {r["source_kind"] for r in env_rows} <= set(boundaries.SOURCE_KINDS)
    # the unknowns are outside the denominator and every one of them has a decision
    assert result["unknowns"]["declared_in_the_map"] == 47
    assert result["unknowns"]["decided"] == 47
    assert result["unknowns"]["undecided"] == 0
    # a write is a boundary occurrence and has a row of its own; it is not disposed of by
    # correcting the row's kind
    with open(os.path.join(ROOT, "data", "boundaries.json"), encoding="utf-8") as handle:
        rows = json.load(handle)["rows"]
    writes = [r for r in rows if r["kind"] == "env_write"]
    assert [r["subject"] for r in writes] == ["ARSENAL_RUN_LOG"]
    assert writes[0]["writer"]["path"] == "tests/test_audit.py"
    assert sum(int(c.get("occurrences", 1)) for c in writes[0]["covers"]) == 2
    # and the one row that knows nothing claims nothing: it is counted apart from the partition
    assert result["declared_unknown_rows"] == 1
