# -*- coding: utf-8 -*-
"""The reverse-engineering tools are registered, governed, and usable where it matters.

Registered is not the same as governed, and governed is not the same as usable.
The three things this file holds:

  * every tool is a canonical registry entry whose limits live in the description
    a caller reads first, with a review that says what it was checked against;
  * a program whose own words forbid automated tools refuses the tool when it is
    pointed at a host, through the same end-to-end gate an old tool meets;
  * the same program does not refuse it on a local file, because a local file
    sends nothing - a blanket refusal would make the layer useless on exactly the
    programs where local analysis is the only permitted move.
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

import re_fixtures  # noqa: E402
from engine import runner  # noqa: E402

TOOLS = {tool["id"]: tool for tool in json.loads(
    (Path(BASE_DIR) / "data" / "tools.json").read_text(encoding="utf-8"))["tools"]}

LIMITS = {
    "bundle_extract": ["zero network requests", "unreachable", "string table"],
    "sourcemap_recover": ["zero network requests", "sources_absent", "version 3"],
    "string_table_decode": ["zero network requests", "rotation", "non-text"],
    "elf_surface": ["zero network requests", "unrecovered", "JNI"],
    "macho_surface": ["zero network requests", "fat binary", "truncated"],
    "apk_surface": ["zero network requests", "dex_malformed", "attributed to the DEX"],
}


def test_every_tool_is_registered_as_canonical_with_a_file_and_a_review():
    for tool_id in LIMITS:
        assert tool_id in TOOLS, "%s is not in the registry" % tool_id
        record = TOOLS[tool_id]
        assert record["merge_status"] == "canonical"
        assert (Path(BASE_DIR) / record["file_path"]).is_file()
        assert (Path(BASE_DIR) / record["review_path"]).is_file()
        assert record["function_group"] in ("bundle_analysis", "binary_analysis", "apk_analysis")


def test_each_declares_its_limits_in_the_description_a_caller_reads_first():
    for tool_id, phrases in LIMITS.items():
        description = TOOLS[tool_id]["description"]
        for phrase in phrases:
            assert phrase in description, "%s does not declare %r" % (tool_id, phrase)


def test_each_review_says_what_it_was_checked_against():
    for tool_id in LIMITS:
        text = (Path(BASE_DIR) / TOOLS[tool_id]["review_path"]).read_text(encoding="utf-8")
        assert "Declared limits" in text, tool_id
        assert "Where it can mislead" in text, tool_id


def test_the_gate_refuses_each_tool_when_it_is_pointed_at_a_host(client, auth, monkeypatch):
    """Registered is not governed: each tool is put through the refusal an old tool gets."""
    from app import runner as app_runner
    from engine import hackerone_api
    from engine.hackerone_api import ProgramScope
    from engine.scope import Asset

    policy = ("Do's\n- Test accounts you own.\n\nDon'ts\n"
              "- DO NOT use automated tools or scanners. Reports as such will be closed as N/A.\n")
    scope = ProgramScope(program="vimeo", assets=[Asset("wildcard", "vimeo.com")], out_of_scope=[],
                         fetched_at="2026-12-16T00:00:00.000Z", details={"policy": policy})
    monkeypatch.setattr(hackerone_api, "fetch_program_scope", lambda p, u, t, **k: scope)
    monkeypatch.setattr(app_runner, "run_tool", lambda *a, **k: {
        "status": "ok", "exit_code": 0, "stdout": "{}", "stderr": "", "duration_ms": 1})

    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})
    arguments = {
        "bundle_extract": ["--bundle", "https://www.vimeo.com/app.js"],
        "sourcemap_recover": ["--bundle", "https://www.vimeo.com/app.js"],
        "string_table_decode": ["--bundle", "https://www.vimeo.com/app.js"],
        "elf_surface": ["--binary", "https://www.vimeo.com/libapp.so"],
        "macho_surface": ["--binary", "https://www.vimeo.com/App"],
    }
    for tool_id, args in arguments.items():
        response = client.post("/api/run_tool/%s" % tool_id,
                               json={"program": "vimeo", "scope_mode": "program", "args": args},
                               headers=headers)
        assert response.status_code == 403, "%s was not refused: %s" % (tool_id, response.get_data(as_text=True))
        detail = response.get_json()["error"]
        assert detail["detail"]["reason"] == "program_rule_forbidden", tool_id
        assert "DO NOT use automated tools or scanners" in detail["message"], tool_id


def test_the_same_program_does_not_refuse_a_local_sample(client, auth):
    """A local file sends nothing, so the rule about automated tools has nothing to refuse.

    If this test starts failing, the layer has been made unusable on the programs
    where a local read is the only work the rules leave open.
    """
    sandbox = Path(runner.work_dir())
    sandbox.mkdir(parents=True, exist_ok=True)
    bundle = sandbox / "local-app.js"
    bundle.write_text(re_fixtures.bundle("v1"), encoding="utf-8")

    headers = dict(auth, **{"X-HackerOne-Username": "nour-h1",
                            "X-HackerOne-Token": "h1-secret-token-value"})
    response = client.post("/api/run_tool/bundle_extract",
                           json={"args": ["--bundle", str(bundle), "--json"]},
                           headers=headers)
    assert response.status_code == 200, response.get_data(as_text=True)
    payload = response.get_json()
    result = payload.get("result", payload)
    body = json.loads(result["stdout"]) if isinstance(result.get("stdout"), str) else result
    assert body["status"] == "completed"
    assert body["counts"]["endpoints"] == 4
