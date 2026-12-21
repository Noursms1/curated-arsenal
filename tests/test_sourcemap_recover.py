# -*- coding: utf-8 -*-
"""Source map recovery: the map is proved before the sources are believed.

The failure this file is built to catch is a map that decodes to something
plausible and is not what the bundle was built from. So the good map is checked
for a byte-identical round-trip and for files that hash to the map's own content,
and the stale map is checked for the refusal and the reason.
"""
from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))

import re_fixtures  # noqa: E402
from engine import runner  # noqa: E402


def sandbox() -> Path:
    return Path(runner.work_dir())


def pair(directory="good", corrupted=False):
    folder = sandbox() / directory
    folder.mkdir(parents=True, exist_ok=True)
    bundle_text, payload, truth = (re_fixtures.corrupted_source_map() if corrupted
                                   else re_fixtures.source_map())
    (folder / "app.min.js").write_text(bundle_text, encoding="utf-8")
    (folder / "app.min.js.map").write_text(payload, encoding="utf-8")
    return folder / "app.min.js", truth


def run(*args):
    return runner.run_tool(os.path.join(BASE_DIR, "data", "scripts", "sourcemap_recover.py"),
                           [str(a) for a in args], timeout=60)


def document(result):
    assert result["exit_code"] == 0, result["stderr"]
    return json.loads(result["stdout"])


def test_the_recovered_files_match_the_map_byte_for_byte():
    """The proving step: round-trip, then a hash per written file against the map."""
    bundle, truth = pair()
    out = sandbox() / "recovered"
    body = document(run("--bundle", bundle, "--out", out, "--json"))

    assert body["round_trip"] == {"checked": True, "identical": True, "segments": 2}
    assert [item["source"] for item in body["recovered"]] == list(truth["sources"])
    for item in body["recovered"]:
        assert item["content"] == truth["sources"][item["source"]]

    for written in body["written"]:
        on_disk = Path(written["path"]).read_bytes()
        expected = truth["sources"][written["source"]].encode()
        assert on_disk == expected
        assert written["sha256"] == hashlib.sha256(expected).hexdigest()
        assert written["matches_map"] is True


def test_the_lines_the_map_does_not_cover_are_counted():
    bundle, truth = pair()
    body = document(run("--bundle", bundle, "--json"))
    assert body["counts"]["generated_lines"] == 3
    assert body["counts"]["generated_lines_mapped"] == truth["generated_lines"]
    assert body["counts"]["generated_lines_unmapped"] == 1
    assert "floor" in body["unrecovered"]


def test_a_stale_map_is_refused_and_names_the_mapping_that_is_wrong():
    bundle, _truth = pair("stale", corrupted=True)
    result = run("--bundle", bundle)
    assert result["exit_code"] == 2
    body = json.loads(result["stdout"])
    assert body["refusal"]["class"] == "map_inconsistent"
    assert body["beyond"][0]["source_line"] == 8
    assert body["beyond"][0]["source"] == "src/api.js"


def test_a_map_that_is_not_on_disk_is_not_fetched():
    folder = sandbox() / "missing"
    folder.mkdir(parents=True, exist_ok=True)
    bundle_text, _payload, _truth = re_fixtures.source_map()
    (folder / "app.min.js").write_text(bundle_text, encoding="utf-8")
    result = run("--bundle", folder / "app.min.js")
    assert result["exit_code"] == 2
    body = json.loads(result["stdout"])
    assert body["refusal"]["class"] == "no_source_map"
    assert "not on disk" in body["refusal"]["detail"]


def test_a_map_without_its_sources_is_refused_rather_than_fetched():
    folder = sandbox() / "nosources"
    folder.mkdir(parents=True, exist_ok=True)
    bundle_text, payload, _truth = re_fixtures.source_map()
    stripped = json.loads(payload)
    stripped.pop("sourcesContent")
    (folder / "app.min.js").write_text(bundle_text, encoding="utf-8")
    (folder / "app.min.js.map").write_text(json.dumps(stripped), encoding="utf-8")
    result = run("--bundle", folder / "app.min.js")
    assert result["exit_code"] == 2
    assert json.loads(result["stdout"])["refusal"]["class"] == "sources_absent"


def test_a_map_that_is_not_json_is_refused():
    folder = sandbox() / "garbage"
    folder.mkdir(parents=True, exist_ok=True)
    bundle_text, _payload, _truth = re_fixtures.source_map()
    (folder / "app.min.js").write_text(bundle_text, encoding="utf-8")
    (folder / "app.min.js.map").write_text("{not json", encoding="utf-8")
    result = run("--bundle", folder / "app.min.js")
    assert result["exit_code"] == 2
    assert json.loads(result["stdout"])["refusal"]["class"] == "map_unreadable"
