# -*- coding: utf-8 -*-
"""The string table, recovered exactly, with the rotation proved to be applied.

An obfuscated table has three answers that are easy to confuse: what the source
says, what the runtime sees, and what a tool that did not apply the rotation
would print. This file asserts all three, because a tool that returns the source
order is right about the bytes and wrong about the strings.
"""
from __future__ import annotations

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

TRUTH = re_fixtures.OBF_TRUTH


def sandbox() -> Path:
    return Path(runner.work_dir())


def sample(name="obf.js", unreadable=False):
    path = sandbox() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(re_fixtures.obfuscated_bundle(unreadable_rotation=unreadable), encoding="utf-8")
    return path


def run(*args):
    return runner.run_tool(os.path.join(BASE_DIR, "data", "scripts", "string_table_decode.py"),
                           [str(a) for a in args], timeout=60)


def document(result):
    assert result["exit_code"] == 0, result["stderr"]
    return json.loads(result["stdout"])


def test_the_table_is_recovered_exactly_and_the_rotation_changes_the_answer():
    """The proving step, in three parts: the set, the rotation, and the reachability."""
    path = sample()
    body = document(run("--bundle", path, "--rotation", "1", "--json"))

    recovered = {row["index"]: row["value"] for row in body["table"]["entries"]}
    assert recovered == TRUTH["entries"], "the table is not the one that was encoded"

    assert [row["value"] for row in body["endpoints"]] == TRUTH["reachable"]
    assert [row["value"] for row in body["unreachable"]] == TRUTH["unreachable"]
    assert [row["value"] for row in body["unreferenced"]] == TRUTH["unreferenced"]
    assert [row["value"] for row in body["non_text"]] == TRUTH["non_text"]

    # The same file decoded as if the table were not rotated must answer
    # differently: that difference is the proof the rotation is applied.
    zero = document(run("--bundle", path, "--rotation", "0", "--json"))
    assert zero["table"]["entries"][0]["value"] == TRUTH["rotation_zero"][0]
    assert zero["endpoints"] == []
    assert zero["table"]["entries"][1]["value"] == TRUTH["rotation_zero"][1]


def test_the_rotation_is_read_from_the_source_when_it_is_stated():
    body = document(run("--bundle", sample(), "--json"))
    assert body["rotation"] == {"detected": True, "applied": 1, "source": "argument"}


def test_an_unreadable_rotation_is_refused_rather_than_read_as_zero():
    result = run("--bundle", sample("obf-var.js", unreadable=True))
    assert result["exit_code"] == 2
    body = json.loads(result["stdout"])
    assert body["refusal"]["class"] == "rotation_undetermined"


def test_a_bundle_with_no_table_is_refused_not_reported_as_an_empty_one():
    path = sandbox() / "plain.js"
    path.write_text(re_fixtures.bundle("v1"), encoding="utf-8")
    result = run("--bundle", path)
    assert result["exit_code"] == 2
    assert json.loads(result["stdout"])["refusal"]["class"] == "no_string_table"


def test_every_entry_is_accounted_for_in_exactly_one_bucket():
    body = document(run("--bundle", sample(), "--rotation", "1", "--json"))
    buckets = (body["reachable"], body["unreachable"], body["unreferenced"], body["non_text"])
    indexes = [row["index"] for bucket in buckets for row in bucket]
    assert sorted(indexes) == list(range(len(TRUTH["entries"])))
    assert len(indexes) == len(set(indexes)), "an entry was reported in two buckets"
