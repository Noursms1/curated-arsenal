# -*- coding: utf-8 -*-
"""The ZIP integrity check, against archives whose answer was written by hand.

`tests/apk_zip_fixtures.py` builds each archive byte by byte from the ZIP
specification, so the right answer is what the builder was told to write and not
what a tool happened to print. Every case below is one of the four distinctions
the check exists to keep, plus the ways a plausible reading goes wrong:

  * a signature inside a stored member's data, and a plausible header planted in
    a gap, are candidates and not entries - and neither is a defect;
  * a data descriptor and a ZIP64 extra field are expected differences, so a
    check that reports every streamed or ZIP64 member as a mismatch fails here;
  * a signed package's only gap is its signing block, and a check that treats a
    gap as an accusation fails on it;
  * a package where nothing disagrees must report nothing, so a check that flags
    everything cannot pass the rest;
  * every finding carries a position and both values, and no finding says the
    package is malicious.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))
sys.path.insert(0, os.path.join(BASE_DIR, "data", "scripts"))

import apk_zip_fixtures as fixtures  # noqa: E402
from engine import runner  # noqa: E402

SCRIPT = os.path.join(BASE_DIR, "data", "scripts", "apk_zip_integrity.py")
FIXTURES = sorted(fixtures.TRUTH)
DEFECT_KINDS = {"duplicate_entry", "overlapping_offsets",
                "central_offset_not_local_header", "local_entry_missing_from_central"}


def sandbox() -> Path:
    return Path(runner.work_dir())


def sample(blob, name):
    path = sandbox() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(blob)
    return path


def run(*args):
    return runner.run_tool(SCRIPT, [str(arg) for arg in args], timeout=120)


def document(result):
    assert result["exit_code"] == 0, result["stderr"]
    body = json.loads(result["stdout"])
    assert body["status"] == "completed", body
    return body


def report(name):
    return document(run("--apk", sample(fixtures.BUILDERS[name](), name + ".apk"), "--json"))


def identity_map(body):
    return {row["name"]: [item["field"] for item in row["identity_differences"]]
            for row in body["results"]["entries"] if row["identity_differences"]}


def expected_map(body):
    return {row["name"]: [item["field"] for item in row["expected_differences"]]
            for row in body["results"]["entries"] if row["expected_differences"]}


# ---------------------------------------------------------------------------
# Every fixture, against the ground truth the builder wrote
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("name", FIXTURES)
def test_each_fixture_reports_what_the_builder_wrote(name):
    body = report(name)
    truth = fixtures.TRUTH[name]
    counts = body["results"]["counts"]
    assert counts["members"] == truth["members"], counts
    assert counts["walked"] == truth["walked"], counts
    assert identity_map(body) == truth["identity"], identity_map(body)
    assert expected_map(body) == truth["expected"], expected_map(body)
    assert sorted(item["kind"] for item in body["results"]["defects"]) == truth["defects"]
    assert counts["incidents"] == truth["incidents"], counts
    assert [item["region"] for item in body["results"]["candidates"]] == truth["candidates"]
    assert [gap["explained_by"] for gap in body["results"]["structure"]["gaps"]] == truth["gaps"]


def test_two_facts_about_one_link_are_one_incident():
    """`offset_not_header` is two findings and one incident, and the report says both.

    The directory's offset names no local header, and the walk reaches a header the
    directory does not name. Both are true, both are reported, and they are one broken
    link: counting them as two independent defects would inflate every headline number
    that says how much is wrong with the package.
    """
    body = report("offset_not_header")
    defects = body["results"]["defects"]
    assert len(defects) == 2
    assert body["results"]["counts"]["defects"] == 2
    assert body["results"]["counts"]["incidents"] == 1
    assert len({item["incident"] for item in defects}) == 1
    assert {item["kind"] for item in defects} == {"central_offset_not_local_header",
                                                  "local_entry_missing_from_central"}
    relations = " ".join(item.get("relation") or "" for item in defects)
    assert "one side of a broken link" in relations
    assert "the other side of the same link" in relations
    assert "2 structural defect(s) in 1 incident(s)" in body["summary"]


def test_no_fixture_reports_more_incidents_than_defects():
    for name in FIXTURES:
        counts = report(name)["results"]["counts"]
        assert counts["incidents"] <= counts["defects"], name


def test_every_defect_the_contract_names_has_a_fixture():
    """The four defect classes are all reachable, and a fixture still reaches each.

    A fixture that quietly stopped producing its defect would leave the class
    untested while the suite stayed green, so the set is asserted rather than
    assumed.
    """
    reached = set()
    for name in FIXTURES:
        reached.update(item["kind"] for item in report(name)["results"]["defects"])
    assert reached == DEFECT_KINDS, reached


# ---------------------------------------------------------------------------
# A gap is not an accusation
# ---------------------------------------------------------------------------
def test_a_signed_package_reports_its_only_gap_and_no_defect():
    body = report("signed")
    gaps = body["results"]["structure"]["gaps"]
    assert [gap["explained_by"] for gap in gaps] == ["apk_signing_block"]
    assert gaps[0]["length"] == body["results"]["structure"]["signing_block"]["size"]
    assert body["results"]["defects"] == []
    assert body["results"]["structure"]["signing_block"]["pairs"], (
        "the signing block's pairs are reported, so a reader can see what is in the gap")
    assert body["results"]["counts"]["defects"] == 0
    assert not [item for item in body["findings"] if item["kind"].startswith("zip_structural")]


def test_an_unexplained_gap_is_reported_and_is_still_not_a_defect():
    body = report("orphan_in_gap")
    gaps = body["results"]["structure"]["gaps"]
    assert [gap["explained_by"] for gap in gaps] == ["none"]
    assert body["results"]["defects"] == []
    assert body["results"]["counts"]["unexplained_gaps"] == 1


# ---------------------------------------------------------------------------
# A signature is a candidate until structure proves it is an entry
# ---------------------------------------------------------------------------
def test_a_signature_inside_a_members_data_is_a_candidate_and_not_an_entry():
    body = report("signature_in_data")
    assert body["results"]["counts"]["members"] == 1
    assert len(body["results"]["candidates"]) == 1
    candidate = body["results"]["candidates"][0]
    assert candidate["region"] == "inside_entry_data"
    assert candidate["cannot_determine"] is True
    assert candidate["proven_by"] is None
    assert body["results"]["defects"] == []
    assert [item["confidence"] for item in body["findings"]] == ["tentative"]


def test_a_planted_header_in_a_gap_is_not_an_entry_the_directory_failed_to_name():
    """The distinction the whole check turns on: a gap is not a missing entry."""
    body = report("orphan_in_gap")
    assert [item["region"] for item in body["results"]["candidates"]] == ["in_gap"]
    assert body["results"]["defects"] == []
    assert body["results"]["structure"]["walk"]["reached"] == 1
    assert body["results"]["structure"]["walk"]["stopped"] is not None


def test_a_header_the_walk_reaches_and_the_directory_does_not_name_is_a_defect():
    body = report("unlisted_local_entry")
    kinds = [item["kind"] for item in body["results"]["defects"]]
    assert kinds == ["local_entry_missing_from_central"]
    assert body["results"]["candidates"] == []
    defect = body["results"]["defects"][0]
    assert defect["local_offset"] is not None
    assert defect["range"][1] > defect["range"][0]


# ---------------------------------------------------------------------------
# Expected differences are not identity differences
# ---------------------------------------------------------------------------
def test_a_data_descriptor_resolves_the_fields_it_carries():
    body = report("data_descriptor")
    assert identity_map(body) == {}
    row = body["results"]["entries"][0]
    descriptor = row["data_descriptor"]
    assert descriptor["signed"] is True
    assert row["resolved_local"]["crc32"] == row["central"]["crc32"]
    assert row["resolved_local"]["compressed_size"] == row["central"]["compressed_size"]
    assert sorted(expected_map(body)["classes.dex"]) == [
        "compressed_size", "crc32", "uncompressed_size"]


def test_an_unsigned_descriptor_is_read_from_the_value_that_matches():
    body = report("data_descriptor_unsigned")
    assert identity_map(body) == {}
    descriptor = body["results"]["entries"][0]["data_descriptor"]
    assert descriptor["signed"] is False
    assert descriptor["crc"] == body["results"]["entries"][0]["central"]["crc32"]


def test_a_zip64_member_resolves_on_both_sides():
    body = report("zip64")
    assert identity_map(body) == {}
    row = body["results"]["entries"][0]
    assert row["central"]["compressed_size"] == 0xFFFFFFFF
    assert row["local"]["compressed_size"] == 0xFFFFFFFF
    assert row["resolved_local"]["compressed_size"] == row["central"]["uncompressed_size"] \
        or row["resolved_local"]["compressed_size"] > 0
    assert row["resolved_local"]["compressed_size"] == len(fixtures.DEX)
    assert row["expected_differences"][0]["resolved_central"] == len(fixtures.DEX)


def test_an_alignment_field_in_the_local_header_is_an_expected_difference():
    body = report("signed")
    for row in body["results"]["entries"]:
        assert [item["field"] for item in row["identity_differences"]] == []
        extra = [item for item in row["expected_differences"] if item["field"] == "extra_field"]
        assert extra, row["name"]
        assert extra[0]["fields"][0]["id"] == "0xd935"
        assert extra[0]["fields"][0]["meaning"] == "android_alignment"


# ---------------------------------------------------------------------------
# A package where nothing disagrees reports nothing
# ---------------------------------------------------------------------------
def test_a_consistent_package_reports_nothing():
    body = report("valid")
    assert body["results"]["counts"] == {
        "members": 2, "anchored_central_directory": 2, "walked": 2,
        "identity_differences": 0, "expected_differences": 0, "undetermined_fields": 0,
        "defects": 0, "incidents": 0, "candidates": 0, "gaps": 0, "unexplained_gaps": 0,
    }
    assert body["findings"] == []
    assert "not a verdict" in body["summary"]


# ---------------------------------------------------------------------------
# Evidence, not a verdict
# ---------------------------------------------------------------------------
@pytest.mark.parametrize("name", FIXTURES)
def test_no_finding_goes_above_low_or_calls_the_package_malicious(name):
    body = report(name)
    severities = {item["severity"] for item in body["findings"]}
    assert severities <= {"info", "low"}, severities
    text = json.dumps(body).lower()
    for word in ("malicious", "tampered", "backdoor", "attack"):
        assert word not in text, word
    assert "not a verdict" in body["summary"]


def test_an_identity_difference_carries_both_values_and_a_position():
    body = report("name_diff")
    row = body["results"]["entries"][0]
    difference = row["identity_differences"][0]
    assert difference["field"] == "name_bytes"
    assert difference["local_hex"] != difference["central_hex"]
    assert row["central"]["local_offset"] is not None
    finding = [item for item in body["findings"]
               if item["kind"] == "zip_identity_difference_name_bytes"]
    assert finding, body["findings"]
    assert str(row["central"]["local_offset"]) in finding[0]["detail"]


def test_an_overlapping_range_says_which_structure_the_extent_came_from():
    body = report("overlapping_offsets")
    defect = [item for item in body["results"]["defects"]
              if item["kind"] == "overlapping_offsets"][0]
    assert defect["extent_source"] == "local_header"
    assert defect["length"] == 40
    assert defect["overlap"][0] == defect["second_range"][0]


# ---------------------------------------------------------------------------
# The reading itself is the evidence
# ---------------------------------------------------------------------------
def test_the_read_counter_is_what_the_run_examined():
    blob = fixtures.valid()
    body = document(run("--apk", sample(blob, "counted.apk"), "--json"))
    assert body["files_examined"] == 1
    assert body["bytes_examined"] == len(blob)
    assert body.get("requests_sent", 0) == 0


def test_a_member_whose_bytes_are_not_compressed_data_is_not_decompressed():
    """Nothing inflates anything: a member that could not is still read."""
    body = report("valid")
    assert body["status"] == "completed"
    assert body["diagnostics"] == []
    assert body["results"]["read_from"].startswith("the ZIP specification")


# ---------------------------------------------------------------------------
# Refusals: a file it cannot read is not a clean result
# ---------------------------------------------------------------------------
def test_a_missing_file_is_refused():
    result = run("--apk", sandbox() / "absent.apk", "--json")
    assert result["exit_code"] == 2
    body = json.loads(result["stdout"])
    assert body["status"] == "refused"
    assert body["refusal"]["class"] == "not_a_local_file"


def test_a_file_that_is_not_a_zip_is_refused():
    path = sandbox() / "not-a-zip.bin"
    path.write_bytes(b"this is not a zip archive at all")
    result = run("--apk", path, "--json")
    assert result["exit_code"] == 2
    body = json.loads(result["stdout"])
    assert body["refusal"]["class"] == "not_a_zip"


def test_a_remote_target_is_refused():
    result = run("--apk", "https://example.com/app.apk", "--json")
    assert result["exit_code"] == 2
    body = json.loads(result["stdout"])
    assert body["refusal"]["class"] == "not_a_local_file"
