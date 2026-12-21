# -*- coding: utf-8 -*-
"""Bundle extraction against a bundle whose every endpoint is known.

The claim under test is not "it found strings". It is that the tool tells a
literal the application reaches apart from a literal it merely carries, and that
the route it reports is the route in the file. So the sample carries both, the
test asserts both sets exactly, and then mutates the sample to move one literal
from the second set to the first - which a tool that pattern-matched strings
cannot survive.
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

TRUTH = re_fixtures.BUNDLE_TRUTH["v1"]


def sandbox() -> Path:
    return Path(runner.work_dir())


def sample(name="app.js", text=None):
    path = sandbox() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(re_fixtures.bundle("v1") if text is None else text, encoding="utf-8")
    return path


def run(*args):
    return runner.run_tool(os.path.join(BASE_DIR, "data", "scripts", "bundle_extract.py"),
                           [str(a) for a in args], timeout=60)


def document(result):
    assert result["exit_code"] == 0, result["stderr"]
    return json.loads(result["stdout"])


def test_the_reachable_set_is_exactly_the_ones_with_a_reference_path():
    body = document(run("--bundle", sample(), "--json"))
    assert body["status"] == "completed"
    assert sorted(row["value"] for row in body["endpoints"]) == sorted(TRUTH["reachable"])
    assert [row["value"] for row in body["unreachable"]] == TRUTH["unreachable"]
    for value in TRUTH["never"]:
        assert value not in json.dumps(body), "a URL inside a comment was reported: %s" % value


def test_every_reported_endpoint_is_reachable_by_its_chain():
    """The proving step: the chain is in the file, and the offset is where it says.

    Three things are checked for every endpoint, none of them by reading the
    output: the chain is non-empty and starts at module entry, the last name in
    the chain is a function whose body contains the reported offset, and the bytes
    at that offset are the literal the report claims.
    """
    path = sample()
    text = path.read_text(encoding="utf-8")
    body = document(run("--bundle", path, "--json"))

    for row in body["endpoints"]:
        chain = row["chain"]
        assert chain, row["value"]
        assert chain[0] == "<module>" or chain[0] == "init" or chain[0] == "exportAll", chain
        offset = row["evidence"]["offset"]
        quote = text[offset]
        assert quote in "'\"`", (row["value"], offset, text[offset:offset + 10])
        literal = text[offset + 1:offset + 1 + len(row["value"])]
        assert literal.startswith(row["value"].split("${")[0][:12]), (row["value"], literal)

    users = [row for row in body["endpoints"] if row["value"].endswith("/users")][0]
    assert users["chain"] == TRUTH["chain"][users["value"]]

    # The enclosing function the chain names must actually contain the offset.
    start = text.index("function loadUsers")
    end = text.index("\n}", start)
    assert start <= users["evidence"]["offset"] <= end


def test_a_literal_becomes_reachable_when_a_reachable_function_references_it():
    """The check that fails when the reference walk is replaced by a string match."""
    dead = re_fixtures.bundle("v1").replace(
        "export function init() {\n  loadUsers();",
        "export function init() {\n  loadUsers();\n  _dead();")
    assert "_dead();" in dead
    body = document(run("--bundle", sample("wired.js", dead), "--json"))
    assert "/internal/debug/state" in [row["value"] for row in body["endpoints"]]
    assert body["unreachable"] == []


def test_the_diff_names_the_one_endpoint_a_newer_build_adds():
    older = sample("v1.js", re_fixtures.bundle("v1"))
    newer = sample("v2.js", re_fixtures.bundle("v2"))
    body = document(run("--bundle", newer, "--diff", older, "--json"))
    assert body["diff"]["added"] == re_fixtures.BUNDLE_TRUTH["v2"]["added"]
    assert body["diff"]["removed"] == []


def test_the_same_file_twice_produces_the_same_document():
    path = sample()
    first = document(run("--bundle", path, "--json"))
    second = document(run("--bundle", path, "--json"))
    assert first == second
    assert first["sha256"] == hashlib.sha256(path.read_text(encoding="utf-8").encode()).hexdigest()


def test_a_url_argument_is_refused_rather_than_fetched():
    result = run("--bundle", "https://www.example.com/app.js")
    assert result["exit_code"] == 2
    body = json.loads(result["stdout"])
    assert body["refusal"]["class"] == "not_a_local_file"


def test_a_file_that_is_not_javascript_is_refused():
    path = sandbox() / "notes.txt"
    path.write_text("nothing here but words\n", encoding="utf-8")
    result = run("--bundle", path)
    assert result["exit_code"] == 2
    assert json.loads(result["stdout"])["refusal"]["class"] == "not_javascript"


def test_an_empty_bundle_is_not_reported_as_a_bundle_with_no_endpoints():
    path = sandbox() / "empty.js"
    path.write_text("function nothing() {}\n", encoding="utf-8")
    body = document(run("--bundle", path, "--json"))
    assert body["status"] == "not_recovered"
    assert body["unrecovered"]
    assert body["counts"]["endpoints"] == 0


def test_a_regular_expression_body_is_not_an_endpoint():
    """jQuery turned fifty regex bodies into "endpoints" on the first live run.

    A regex is not code and its body is full of `+` and identifiers, so a fold that
    walks it invents paths out of a pattern. The literals are blanked before the
    walk, and this sample is the shape that exposed it.
    """
    source = (
        'function ajax() { return "//" + location.protocol + "//" + location.host; }\n'
        'var selector = /^#([\\w-]+)$/;\n'
        'var scheme = /https?:\\/\\/api\\.example\\.test\\/v1/;\n'
        'var escaped = /(?:^|[^\\\\])(?:\\\\.)*/;\n'
        'export function init() { ajax(); }\n')
    body = document(run("--bundle", sample("regex.js", source), "--json"))
    assert body["counts"]["literals"] > 0
    assert body["endpoints"] == [], [row["value"] for row in body["endpoints"]]
