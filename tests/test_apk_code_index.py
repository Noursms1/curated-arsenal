# -*- coding: utf-8 -*-
"""`apk_code_index` against fixtures whose truth was written before the tool.

The tool is an inventory: classes, methods, strings and endpoints, each with the
DEX it came from and the table index or file offset it sits at, with defined and
referenced kept apart. The fixtures in `apk_code_index_fixtures.py` are built byte
by byte, so every number asserted here comes from what the builder wrote.

What is asserted, and why each one is a failure mode and not a formality:

1. the counts are the builder's counts, per DEX and per package;
2. every listed item carries a source that resolves - the DEX, the index, the
   offset - and the class_data item a method names is inside the file;
3. the denominators stay separate: defined classes against referenced types,
   defined methods against referenced methods, the whole string pool against the
   strings classified as endpoints, and no total or percentage across them;
4. a `partial` run is never presented as exact: the ceiling that cut it is named,
   the count it established says `lower_bound`, and the status says `partial`;
5. the three corruptions of a DEX refuse the package with `dex_malformed` and
   name the file, instead of reporting the DEX files that happened to parse;
6. the offset boundary is exact: an item whose last byte is the file's last byte
   is read, and the same item one byte past it is refused;
7. Hermes is named and not opened, and a Hermes bytecode file is refused rather
   than parsed as something else;
8. the run sends nothing and writes nothing it did not declare.
"""
from __future__ import annotations

import json
import os
import sys
import zipfile
from pathlib import Path

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from engine import runner  # noqa: E402
import apk_code_index_fixtures as fixtures  # noqa: E402

SCRIPT = os.path.join(BASE_DIR, "data", "scripts", "apk_code_index.py")


def sandbox() -> Path:
    """The runner sandbox: argv paths must stay inside it, so fixtures live here."""
    return Path(runner.work_dir())


def write(name: str, payload: bytes) -> Path:
    path = sandbox() / name
    path.write_bytes(payload)
    return path


def run(path: Path, *extra: str):
    return runner.run_tool(SCRIPT, ["--apk", str(path), *extra], timeout=120)


def document(path: Path, *extra: str):
    result = run(path, "--json", *extra)
    assert result["exit_code"] == 0, result["stderr"] or result["stdout"]
    return json.loads(result["stdout"])


def refused(path, *extra: str):
    result = run(path, "--json", *extra)
    assert result["exit_code"] == 2, result["stdout"] or result["stderr"]
    return json.loads(result["stdout"])["refusal"]


# ---------------------------------------------------------------------------
# The counts and their sources
# ---------------------------------------------------------------------------


def test_the_counts_are_the_ones_the_builder_wrote():
    payload, truth = fixtures.build_index_apk()
    report = document(write("clean.apk", payload))
    results = report["results"]
    assert report["status"] == "completed"
    assert [dex["name"] for dex in results["dex"]] == fixtures.EXPECTED["clean"]["dex_names"]
    for dex in results["dex"]:
        expected = truth[dex["name"]]
        assert dex["counts"] == expected["counts"], dex["name"]
        assert dex["defined"]["classes"] == expected["counts"]["classes"], dex["name"]
        assert dex["defined"]["methods"] == expected["defined_methods"], dex["name"]
        assert dex["strings"]["total"] == expected["counts"]["strings"], dex["name"]
        assert dex["strings"]["endpoints"]["count"] == len(expected["endpoints"]), dex["name"]
        assert dex["checksum"]["matches"] is True, dex["name"]
        assert dex["signature"]["matches"] is True, dex["name"]
        assert dex["file_size_matches"] is True, dex["name"]
    assert results["classes"]["defined"]["count"] == fixtures.EXPECTED["clean"]["defined_classes"]
    assert results["methods"]["defined"]["count"] == fixtures.EXPECTED["clean"]["defined_methods"]
    assert (results["classes"]["referenced_types"]["count"]
            >= fixtures.EXPECTED["clean"]["referenced_types_at_least"])
    assert (results["methods"]["referenced"]["count"]
            >= fixtures.EXPECTED["clean"]["referenced_methods_at_least"])
    assert results["strings"]["endpoints"]["count"] == fixtures.EXPECTED["clean"]["endpoint_count"]


def test_every_class_comes_out_with_the_dex_and_the_offset_it_sits_at():
    payload, truth = fixtures.build_index_apk()
    results = document(write("classes.apk", payload))["results"]
    listed = {(item["dex"], item["name"]): item for item in results["classes"]["defined"]["items"]}
    for dex_name, dex_truth in truth.items():
        for entry in dex_truth["classes"]:
            item = listed[(dex_name, entry["name"])]
            assert item["class_def_offset"] == entry["class_def_offset"]
            assert item["class_data_offset"] == entry["class_data_offset"]
            assert item["class_def_index"] == dex_truth["class_names"].index(entry["name"])
    # The source resolves: every offset is inside the file it names.
    for item in results["classes"]["defined"]["items"]:
        assert 0 < item["class_def_offset"] < truth[item["dex"]]["size"]
        assert 0 < item["class_data_offset"] < truth[item["dex"]]["size"]


def test_every_defined_method_carries_its_class_its_dex_and_its_method_index():
    payload, truth = fixtures.build_index_apk()
    results = document(write("methods.apk", payload))["results"]
    listed = {(item["dex"], item["name"]): item for item in results["methods"]["defined"]["items"]}
    for dex_name, dex_truth in truth.items():
        for entry in dex_truth["methods"]:
            item = listed[(dex_name, entry["name"])]
            assert item["class"] == entry["class"]
            assert item["method_index"] == entry["method_index"]
            assert item["class_data_offset"] == entry["class_data_offset"]
            assert 0 < item["item_offset"] < dex_truth["size"]
    # A method with no code is a declaration, and the report says so rather than
    # implying instructions it did not read.
    assert all(item["has_code"] is False for item in results["methods"]["defined"]["items"])


def test_every_endpoint_carries_its_dex_its_index_and_its_offset():
    payload, truth = fixtures.build_index_apk()
    results = document(write("endpoints.apk", payload))["results"]
    listed = {(item["dex"], item["value"]): item
              for item in results["strings"]["endpoints"]["items"]}
    expected = {(dex_name, endpoint["value"]): dict(endpoint, dex=dex_name)
                for dex_name, dex_truth in truth.items()
                for endpoint in dex_truth["endpoints"]}
    assert set(listed) == set(expected)
    for key, item in listed.items():
        assert item["string_index"] == expected[key]["string_index"]
        assert item["data_offset"] == expected[key]["data_offset"]
        assert item["family"] == expected[key]["family"]
        assert 0 < item["data_offset"] < truth[item["dex"]]["size"]


def test_a_string_that_looks_like_an_address_and_is_not_one_is_not_an_endpoint():
    payload, _truth = fixtures.build_index_apk()
    results = document(write("not-endpoints.apk", payload))["results"]
    classified = {item["value"] for item in results["strings"]["endpoints"]["items"]}
    for value in fixtures.NOT_ENDPOINTS:
        assert value not in classified, value
    # And they are still in the pool: not classified is not the same as absent.
    assert results["strings"]["total"]["count"] > results["strings"]["endpoints"]["count"]


# ---------------------------------------------------------------------------
# The denominators
# ---------------------------------------------------------------------------


def test_defined_and_referenced_are_different_numbers_from_different_tables():
    payload, truth = fixtures.build_index_apk()
    results = document(write("denominators.apk", payload))["results"]
    rows = {row["category"]: row for row in results["denominators"]}
    assert set(rows) == {"classes", "methods", "strings"}
    assert rows["classes"]["defined_source"] == "class_defs"
    assert rows["classes"]["referenced_source"] == "type_ids"
    assert rows["methods"]["defined_source"] == "class_data"
    assert rows["methods"]["referenced_source"] == "method_ids"
    assert rows["strings"]["total_source"] == "string_ids"
    # The fixture is built so the pairs cannot be equal by accident: a DEX
    # references types it does not define and calls methods it does not declare.
    assert rows["classes"]["defined"] < rows["classes"]["referenced"]
    assert rows["methods"]["defined"] < rows["methods"]["referenced"]
    assert rows["strings"]["classified"] < rows["strings"]["total"]
    assert sum(dex["counts"]["classes"] for dex in results["dex"]) == rows["classes"]["defined"]
    assert sum(dex["counts"]["types"] for dex in results["dex"]) == rows["classes"]["referenced"]
    assert sum(dex["counts"]["methods"] for dex in results["dex"]) == rows["methods"]["referenced"]


def test_no_total_and_no_percentage_is_stated_across_the_denominators():
    payload, _truth = fixtures.build_index_apk()
    report = document(write("no-ratio.apk", payload))
    results = report["results"]
    assert results["combined_ratio"]["stated"] is False

    # No key anywhere in the report is a share of one denominator over another,
    # and no value is a fraction: a percentage would have to be one or the other.
    def keys(node):
        if isinstance(node, dict):
            for key, value in node.items():
                yield key
                yield from keys(value)
        elif isinstance(node, list):
            for item in node:
                yield from keys(item)

    for key in keys(results):
        assert key == "combined_ratio" or not any(
            word in key.lower() for word in ("percent", "ratio", "share_of", "coverage")
        ), key
    def floats(node):
        if isinstance(node, dict):
            for value in node.values():
                yield from floats(value)
        elif isinstance(node, list):
            for item in node:
                yield from floats(item)
        elif isinstance(node, float):
            yield node

    assert list(floats(results)) == []
    # Every count in the denominators block belongs to exactly one row: nothing
    # in the report adds a class count to a type count.
    for row in results["denominators"]:
        assert set(row) >= {"category", "exact"}
        assert len([key for key in row if key.endswith("_source")]) >= 2


def test_every_count_states_where_it_came_from():
    payload, _truth = fixtures.build_index_apk()
    results = document(write("sources.apk", payload))["results"]
    for block in (results["classes"]["defined"], results["classes"]["referenced_types"],
                  results["methods"]["defined"], results["methods"]["referenced"],
                  results["strings"]["total"], results["strings"]["endpoints"]):
        assert block["source"], block
        assert isinstance(block["count"], int)
        assert isinstance(block["by_dex"], dict)
        assert block["by_dex"], block


# ---------------------------------------------------------------------------
# partial is never exact
# ---------------------------------------------------------------------------


def test_a_string_ceiling_reports_partial_and_never_calls_it_exact():
    payload, _truth = fixtures.build_index_apk()
    report = document(write("strings-ceiling.apk", payload), "--max-strings", "10")
    results = report["results"]
    assert report["status"] == "partial"
    assert results["status"] == "partial"
    assert results["strings"]["total"]["count"] == sum(
        dex["counts"]["strings"] for dex in results["dex"])
    # The count of strings is exact - it is the header's own table size - and the
    # classification is not, because not every string was read.
    assert results["strings"]["total"]["exact"] is True
    assert results["strings"]["endpoints"]["exact"] is False
    assert "lower_bound" in results["strings"]["endpoints"]["count_is"]
    assert results["limits_hit"], "the ceiling that cut the run has to be named"
    assert any("strings" in note for note in results["limits_hit"])


def test_a_method_ceiling_reports_partial_and_marks_the_count_a_lower_bound():
    payload, _truth = fixtures.build_index_apk()
    report = document(write("methods-ceiling.apk", payload), "--max-methods", "6")
    results = report["results"]
    assert report["status"] == "partial"
    assert results["methods"]["defined"]["exact"] is False
    assert "lower_bound" in results["methods"]["defined"]["count_is"]
    assert results["methods"]["defined"]["count"] <= 6
    assert any("methods" in note for note in results["limits_hit"])


def test_a_row_ceiling_lists_what_it_prints_and_counts_what_it_left_out():
    payload, _truth = fixtures.build_index_apk()
    results = document(write("rows.apk", payload), "--list-limit", "3")["results"]
    for block in (results["classes"]["defined"], results["methods"]["defined"],
                  results["methods"]["referenced"], results["strings"]["endpoints"],
                  results["classes"]["referenced_types"]):
        assert block["listed"] == len(block["items"]) <= 3
        assert block["omitted"] == block["count"] - block["listed"], block["source"]


def test_a_ceiling_above_the_declared_one_is_refused_rather_than_widened():
    payload, _truth = fixtures.build_index_apk()
    path = write("ceiling.apk", payload)
    refusal = refused(path, "--max-strings", "999999")
    assert refusal["class"] == "invalid_limit"
    assert "500000" in refusal["detail"]


def test_the_declared_limits_are_in_the_report():
    payload, _truth = fixtures.build_index_apk()
    limits = document(write("limits.apk", payload))["results"]["limits"]
    assert limits["apk_max_bytes"] == 512 * 1024 * 1024
    assert limits["dex_max_files"] == 64
    assert limits["strings_scanned_ceiling"] == 500000
    assert limits["defined_methods_ceiling"] == 200000
    assert limits["rows_listed_ceiling"] == 200


# ---------------------------------------------------------------------------
# The fixtures that must be refused, and the boundary that must not be
# ---------------------------------------------------------------------------


def test_a_corrupt_dex_refuses_the_package_and_names_the_file():
    for kind, expected_class in fixtures.EXPECTED["corrupt"].items():
        payload, _truth = fixtures.build_corrupt_apk(kind)
        refusal = refused(write("corrupt-%s.apk" % kind, payload))
        assert refusal["class"] == expected_class, kind
        assert "classes2.dex" in refusal["detail"], kind


def test_an_item_ending_on_the_last_byte_is_read_and_one_byte_past_it_is_refused():
    payload, _truth = fixtures.build_boundary_apk("last_byte_exact")
    report = document(write("boundary-exact.apk", payload))
    assert report["status"] == "completed"
    exact = next(dex for dex in report["results"]["dex"] if dex["name"] == "classes2.dex")
    assert exact["file_size_matches"] is True
    assert exact["defined"]["classes"] == 1

    payload, _truth = fixtures.build_boundary_apk("one_past")
    refusal = refused(write("boundary-past.apk", payload))
    assert refusal["class"] == fixtures.EXPECTED["boundary"]["one_past"]
    assert "classes2.dex" in refusal["detail"]


def test_a_dex_count_over_the_ceiling_is_refused_with_both_numbers():
    payload, _truth = fixtures.build_index_apk()
    refusal = refused(write("too-many.apk", payload), "--max-dex", "2")
    assert refusal["class"] == "too_many_dex"
    assert "3" in refusal["detail"] and "2" in refusal["detail"]


def test_a_container_without_a_dex_is_not_an_apk():
    path = sandbox() / "no-dex.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", fixtures.MANIFEST.encode("utf-8"))
    assert refused(path)["class"] == "not_an_apk"


def test_a_remote_target_and_a_file_that_is_not_a_zip_are_refused_by_class():
    assert refused("https://example.test/app.apk")["class"] == "not_a_local_file"
    assert refused(sandbox() / "missing.apk")["class"] == "not_a_local_file"
    assert refused(write("plain.apk", b"not a zip"))["class"] == "not_an_apk"


def test_the_refusal_classes_the_tool_declares_are_the_ones_it_uses():
    source = Path(SCRIPT).read_text(encoding="utf-8")
    for kind in ("not_a_local_file", "not_an_apk", "too_large", "too_many_dex",
                 "dex_malformed", "unreadable", "hermes_deferred", "invalid_limit"):
        assert '"%s"' % kind in source, kind


# ---------------------------------------------------------------------------
# Hermes: named, deferred, and not opened
# ---------------------------------------------------------------------------


def test_a_hermes_bundle_is_named_and_deferred_and_never_read():
    payload, _truth = fixtures.build_index_apk(hermes=True)
    results = document(write("hermes.apk", payload))["results"]
    hermes = results["hermes"]
    assert hermes["present"] is True
    assert hermes["state"] == fixtures.EXPECTED["hermes"]["state"]
    assert fixtures.EXPECTED["hermes"]["present_member"] in hermes["members"]
    assert "not opened" in hermes["note"]
    # The inventory is still the APK's: the bundle changed nothing in the DEX
    # numbers, which is the point of leaving it alone.
    assert results["classes"]["defined"]["count"] == fixtures.EXPECTED["clean"]["defined_classes"]


def test_a_hermes_bytecode_file_is_refused_rather_than_parsed_as_something_else():
    path = write("bundle.hbc", b"\xc6\x1f\xbc\x03" + bytes(32))
    refusal = refused(path)
    assert refusal["class"] == "hermes_deferred"
    assert "Hermes" in refusal["detail"]


# ---------------------------------------------------------------------------
# What the run does not do
# ---------------------------------------------------------------------------


def test_the_run_sends_nothing_and_does_not_claim_decompilation():
    payload, _truth = fixtures.build_index_apk()
    report = document(write("quiet.apk", payload))
    assert report["requests_sent"] == 0
    assert report["files_examined"] >= 1
    assert report["results"]["decompilation"]["claimed"] is False
    assert "decompile" in report["results"]["decompilation"]["why"]


def test_the_run_writes_nothing_but_the_output_it_was_given():
    payload, _truth = fixtures.build_index_apk()
    path = write("writes.apk", payload)
    before = {entry.name for entry in sandbox().iterdir()}
    document(path)
    assert {entry.name for entry in sandbox().iterdir()} == before

    out = sandbox() / "document.json"
    if out.exists():
        out.unlink()
    document(path, "--out", str(out))
    assert out.is_file()
    written = json.loads(out.read_text(encoding="utf-8"))
    assert written["classes"]["defined"]["count"] == fixtures.EXPECTED["clean"]["defined_classes"]
