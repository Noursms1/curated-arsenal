# -*- coding: utf-8 -*-
"""The APK surface, checked against a container and a DEX this repository wrote itself.

The sample is built field by field in `tests/re_fixtures.py`: the members, the DEX
header, the string pool, the class table and the manifest are known because the
builder put them there. Three things are asserted, and the second is the one that
makes the first worth anything:

  * the report's hashes, classes, strings, permissions and credentials are the
    ones the builder wrote;
  * every credential the tool attributes to a DEX is also found by a raw byte
    search of that same member, a path that never touches the DEX parser - so the
    attribution is checked against the file rather than against the parser's word;
  * the same container built without the planted credentials reports none of them,
    which a scanner that fires on shape alone cannot do.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
import zipfile
from pathlib import Path

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))

import re_fixtures  # noqa: E402
from engine import runner  # noqa: E402


def sandbox() -> Path:
    return Path(runner.work_dir())


def sample(name="fixture.apk", **kwargs):
    blob, truth = re_fixtures.build_apk(**kwargs)
    path = sandbox() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(blob)
    return path, truth


def run(*args):
    return runner.run_tool(os.path.join(BASE_DIR, "data", "scripts", "apk_surface.py"),
                           [str(a) for a in args], timeout=120)


def document(result):
    assert result["exit_code"] == 0, result["stderr"]
    body = json.loads(result["stdout"])
    assert body["status"] == "completed", body
    return body


def full_document(body):
    """The whole of every table, from the file the report names and hashes.

    The report itself prints a sample of each table, because a real package's
    tables are megabytes and the runner keeps 128 KiB of output. Completeness
    moved into this document, so the test reads it rather than the sample: what
    the tool read is asserted against what it says it read.
    """
    block = body["results"]["report"]["full_document"]
    assert block, "this run wrote no full document"
    with open(block["path"], "rb") as handle:
        raw = handle.read()
    assert hashlib.sha256(raw).hexdigest() == block["sha256"], "the document does not match its hash"
    assert len(raw) == block["size"]
    return json.loads(raw)


def refused(result):
    assert result["exit_code"] == 2, result["stdout"] + result["stderr"]
    body = json.loads(result["stdout"])
    assert body["status"] == "refused", body
    return body["refusal"]


# --------------------------------------------------------------------------
# Ground truth
# --------------------------------------------------------------------------

def test_the_hashes_are_the_ones_the_builder_wrote():
    path, truth = sample()
    body = document(run("--apk", path, "--json"))
    results = body["results"]
    full = full_document(body)

    assert results["apk"]["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert results["apk"]["size"] == path.stat().st_size
    assert results["apk"]["entries"] == len(truth["members"])

    with zipfile.ZipFile(path) as archive:
        for entry in full["entries"]:
            assert entry["sha256"] == hashlib.sha256(archive.read(entry["name"])).hexdigest(), entry["name"]
    assert sorted(entry["name"] for entry in full["entries"]) == sorted(truth["members"])
    assert [entry["name"] for entry in results["entries"]] == \
        [entry["name"] for entry in full["entries"]][:len(results["entries"])]


def test_the_dex_tables_and_strings_are_the_ones_the_builder_wrote():
    path, truth = sample()
    body = document(run("--apk", path, "--json"))
    results = body["results"]
    full = full_document(body)

    assert [dex["name"] for dex in results["dex"]] == sorted(truth["dex"], key=lambda n: (len(n), n))
    for dex in results["dex"]:
        expected = truth["dex"][dex["name"]]
        assert full["classes"][dex["name"]] == expected["classes"], dex["name"]
        for text in expected["strings"]:
            assert text in full["strings"][dex["name"]], (dex["name"], text)
        assert results["classes"][dex["name"]] == expected["classes"][:len(results["classes"][dex["name"]])]
        assert results["class_counts"][dex["name"]] == len(expected["classes"])
        assert dex["counts"]["classes"] == len(expected["classes"])
        assert dex["counts"]["strings"] == len(set(expected["strings"]) | set(expected["classes"]))
        assert dex["checksum"]["matches"] is True, dex["name"]
        assert dex["signature"]["matches"] is True, dex["name"]
        assert dex["file_size_matches"] is True, dex["name"]


def test_the_manifest_permissions_and_flags_are_the_ones_the_builder_wrote():
    path, truth = sample()
    results = document(run("--apk", path, "--json"))["results"]
    manifest = results["manifest"]
    assert manifest["package"] == truth["package"]
    assert manifest["permissions"] == sorted(truth["permissions"])
    assert manifest["debuggable_declared"] is truth["debuggable"]
    assert manifest["components"]["activity"]["explicitly_exported"] == truth["exported_components"]["activity"]


def test_the_credentials_found_are_exactly_the_ones_planted_and_in_the_dex_that_carries_them():
    path, truth = sample()
    results = document(run("--apk", path, "--json"))["results"]
    found = {item["family"]: item for item in results["secrets"]["found"]}
    assert set(found) == set(truth["planted"]), sorted(set(found) ^ set(truth["planted"]))
    for family, literal in truth["planted"].items():
        assert found[family]["value"] == literal, family
        assert found[family]["dex"] == truth["planted_dex"][family], family


def test_each_finding_carries_the_literal_its_dex_and_the_reason_it_matters():
    path, truth = sample()
    body = document(run("--apk", path, "--json"))
    by_kind = {finding["kind"]: finding for finding in body["findings"]}
    for family, literal in truth["planted"].items():
        finding = by_kind["android_secret_%s" % family]
        assert literal in finding["detail"]
        assert truth["planted_dex"][family] in finding["detail"]
        assert finding["why_it_matters"], family
        assert finding["severity"] in ("critical", "high", "medium"), family


# --------------------------------------------------------------------------
# The check that is not the tool's own word
# --------------------------------------------------------------------------

def test_every_attribution_is_confirmed_by_a_raw_byte_search_of_the_member_it_names():
    """The DEX parser's claim, checked against the container it came from.

    The tool says a literal is in the string pool of classes2.dex. This reads that
    member's bytes with no DEX parsing at all and requires the literal to be
    there - and requires it not to be in the other DEX, so a report that puts
    every string in the first file it opened fails.
    """
    path, truth = sample()
    results = document(run("--apk", path, "--json"))["results"]
    with zipfile.ZipFile(path) as archive:
        members = {name: archive.read(name) for name in archive.namelist()}
    for item in results["secrets"]["found"]:
        literal = item["value"].encode("utf-8")
        assert literal in members[item["dex"]], item["family"]
        for other in truth["dex"]:
            if other != item["dex"]:
                assert literal not in members[other], (item["family"], other)


def test_the_strings_that_look_like_credentials_and_are_not_are_not_reported():
    path, truth = sample()
    results = document(run("--apk", path, "--json"))["results"]
    reported = {item["value"] for item in results["secrets"]["found"]}
    for literal in truth["not_secrets"]:
        assert literal not in reported, literal
    # The controls are in the pool the scan covered: an absence that came from not
    # looking would prove nothing.
    assert all(any(literal in text for text in results["strings"]["classes.dex"])
               for literal in truth["not_secrets"])


def test_the_same_container_without_the_credentials_reports_none_of_them():
    """The differential: a scanner that fires on shape cannot pass both builds."""
    path, truth = sample("clean.apk", planted=False)
    body = document(run("--apk", path, "--json"))
    assert body["results"]["secrets"]["found"] == []
    assert not [finding for finding in body["findings"] if finding["kind"].startswith("android_secret_")]
    assert truth["planted"] == {}
    # The rest of the report still works on a clean build.
    assert body["results"]["counts"]["dex"] == 2


def test_a_corrupted_dex_is_reported_against_its_own_checksum_and_signature():
    path, truth = sample("corrupt.apk", corrupt_dex=True)
    results = document(run("--apk", path, "--json"))["results"]
    assert results["dex_integrity"]["classes.dex"]["checksum_matches"] is False
    assert results["dex_integrity"]["classes.dex"]["signature_matches"] is False
    assert results["dex_integrity"]["classes2.dex"]["checksum_matches"] is True
    # The corruption does not stop the string scan: the file is readable, it just
    # is not the file its header says it is.
    assert len(results["secrets"]["found"]) == len(truth["planted"])


# --------------------------------------------------------------------------
# Refusals, one test per declared class
# --------------------------------------------------------------------------

def test_a_remote_target_is_refused_as_not_a_local_file():
    assert refused(run("--apk", "https://example.test/app.apk", "--json"))["class"] == "not_a_local_file"
    assert refused(run("--apk", sandbox() / "missing.apk", "--json"))["class"] == "not_a_local_file"


def test_a_file_that_is_not_a_zip_and_a_zip_that_is_not_an_apk_are_refused_as_not_an_apk():
    plain = sandbox() / "not-a-zip.apk"
    plain.write_bytes(b"this is not a zip archive")
    assert refused(run("--apk", plain, "--json"))["class"] == "not_an_apk"

    empty = sandbox() / "empty.apk"
    with zipfile.ZipFile(empty, "w") as archive:
        archive.writestr("readme.txt", b"nothing to see")
    assert refused(run("--apk", empty, "--json"))["class"] == "not_an_apk"


def test_an_archive_over_the_limit_is_refused_before_it_is_read():
    big = sandbox() / "huge.apk"
    with open(big, "wb") as handle:
        handle.truncate(600 * 1024 * 1024)
    assert refused(run("--apk", big, "--json"))["class"] == "too_large"


def test_a_dex_whose_tables_cannot_be_walked_refuses_the_apk():
    path, _ = sample()
    broken = sandbox() / "broken-dex.apk"
    with zipfile.ZipFile(path) as source:
        members = {name: source.read(name) for name in source.namelist()}
    members["classes.dex"] = members["classes.dex"][:0x40]
    with zipfile.ZipFile(broken, "w") as target:
        for name, payload in members.items():
            target.writestr(name, payload)
    refusal = refused(run("--apk", broken, "--json"))
    assert refusal["class"] == "dex_malformed"
    assert "classes.dex" in refusal["detail"]


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a file with no permissions")
def test_a_file_that_cannot_be_read_is_refused_as_unreadable():
    path, _ = sample()
    locked = sandbox() / "locked.apk"
    locked.write_bytes(path.read_bytes())
    locked.chmod(0)
    try:
        assert refused(run("--apk", locked, "--json"))["class"] == "unreadable"
    finally:
        locked.chmod(0o600)


def test_the_tool_declares_the_classes_it_refuses_under():
    source = (Path(BASE_DIR) / "data" / "scripts" / "apk_surface.py").read_text(encoding="utf-8")
    assert "REFUSAL_CLASSES" in source
    for kind in ("not_a_local_file", "not_an_apk", "too_large", "dex_malformed", "unreadable"):
        assert '"%s"' % kind in source, kind
