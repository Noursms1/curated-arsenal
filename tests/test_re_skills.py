# -*- coding: utf-8 -*-
"""The skill layer is loaded, not stored: every skill binds a tool, a command and a test.

A document cannot fail a test, so this file asks the layer the questions a
document cannot answer. Does every skill name a registered tool? Does the command
it prints run? Does the test it names exist? Do the refusal classes it documents
match the ones the tool declares? And does the loader notice when any of that
stops being true - which is checked by breaking a skill on purpose.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import sys
from pathlib import Path

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))

import re_fixtures  # noqa: E402
from engine import runner, skills  # noqa: E402


def sandbox() -> Path:
    return Path(runner.work_dir())


def write(name, content):
    path = sandbox() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    return path


FIXTURES = {
    "bundle-endpoints": lambda: write("skill-app.js", re_fixtures.bundle("v1")),
    # The map has to be named what the bundle names, or the tool correctly
    # refuses to look for it anywhere else.
    "sourcemap-recovery": lambda: (
        write("app.min.js.map", re_fixtures.source_map()[1]),
        write("skill-app.min.js", re_fixtures.source_map()[0]))[1],
    "string-table": lambda: write("skill-obf.js", re_fixtures.obfuscated_bundle()),
    "native-elf": lambda: write("skill-lib.so", re_fixtures.build_elf()),
    "apk-surface": lambda: write("skill-sample.apk", re_fixtures.build_apk()[0]),
    "dex-code": lambda: write("skill-code.apk", re_fixtures.build_code_apk()[0]),
    "native-decompile": lambda: write("skill-rea.so", re_fixtures.build_elf()),
    "macho-surface": lambda: write("skill-App", re_fixtures.build_macho()),
}


def test_the_layer_validates_with_no_problems():
    problems = skills.validate()
    assert problems == [], "\n".join(problems)


def test_every_skill_names_a_registered_canonical_tool_and_a_test_that_exists():
    loaded = skills.load_skills()
    assert len(loaded) == 8
    tools = {tool["id"]: tool for tool in json.loads(
        (Path(BASE_DIR) / "data" / "tools.json").read_text(encoding="utf-8"))["tools"]}
    for skill in loaded:
        assert tools[skill["tool"]]["merge_status"] == "canonical", skill["name"]
        check = skill["example"]["check"]
        path, _, function = check.partition("::")
        assert (Path(BASE_DIR) / path).is_file(), skill["name"]
        assert function in (Path(BASE_DIR) / path).read_text(encoding="utf-8"), skill["name"]


def test_the_order_is_the_order_the_hunt_needs():
    loaded = skills.load_skills()
    assert [skill["order"] for skill in loaded] == [1, 2, 3, 4, 5, 6, 7, 8]
    assert loaded[0]["name"] == "bundle-endpoints", "the capability with a live target runs first"
    assert loaded[-1]["name"] == "native-decompile", (
        "the capability that needs an environment this repository does not carry runs last")
    assert loaded[-2]["name"] == "macho-surface", "the capability with no live target runs second to last"
    for skill in loaded:
        assert skill["why"], "%s does not say why it is in the order it is in" % skill["name"]


# A capability whose dependency is not installed in this repository cannot print a
# command that completes here. It still has to run to its documented refusal, by
# name: the class below is the one its frontmatter and its skill both state, so a
# wrapper that stopped refusing for the right reason fails this test rather than
# passing as "needs a dependency".
EXPECTED_REFUSAL = {"native-decompile": "rea_absent"}


@pytest.mark.parametrize("skill", skills.load_skills(), ids=[s["name"] for s in skills.load_skills()])
def test_the_command_each_skill_prints_actually_runs(skill):
    """The worked example is executable, not illustrative."""
    path = FIXTURES[skill["name"]]()
    command = skill["example"]["command"].replace("SAMPLE", str(path))
    command = command.replace("PROGRAM", "skill-check")
    tokens = shlex.split(command)
    assert tokens[0] == "python"
    script = os.path.join(BASE_DIR, tokens[1])
    assert os.path.isfile(script), tokens[1]
    result = runner.run_tool(script, tokens[2:], timeout=60)
    expected = EXPECTED_REFUSAL.get(skill["name"])
    if expected:
        assert result["exit_code"] == 2, result["stdout"] + result["stderr"]
        body = json.loads(result["stdout"])
        assert body["status"] == "refused", body
        assert body["refusal"]["class"] == expected, body
        assert body["refusal"]["detail"], "a refusal with no reason is not an answer"
        return
    assert result["exit_code"] == 0, result["stderr"]
    body = json.loads(result["stdout"])
    assert body["status"] == "completed", body


def test_the_loader_notices_a_skill_that_drifted(tmp_path):
    """A check that cannot fail has not run: break a skill and require the loader to say so."""
    broken = tmp_path / "re"
    folder = broken / "drifted"
    folder.mkdir(parents=True)
    (folder / "SKILL.md").write_text(
        "---\nname: drifted\ncapability: nothing\ntool: no_such_tool\norder: 9\n"
        "proves: nothing\nwhy: nothing\n---\n\n# Drifted\n\n## What it answers\nnothing\n\n"
        "## Refusal classes\n- `made_up` - not a class any tool declares\n", encoding="utf-8")
    problems = skills.validate(skills.load_skills(str(broken)))
    joined = "\n".join(problems)
    assert "tool 'no_such_tool' is not in the registry" in joined
    assert "missing section" in joined
    assert "the worked example is missing" in joined
    assert "documented refusal classes the tool does not declare" in joined or \
           "not in the registry" in joined


def test_the_app_serves_the_layer(client):
    response = client.get("/api/skills")
    assert response.status_code == 200
    payload = response.get_json()
    result = payload.get("result", payload)
    assert result["total"] == 8
    assert [entry["tool"] for entry in result["skills"]] == [
        "bundle_extract", "sourcemap_recover", "string_table_decode", "elf_surface", "apk_surface",
        "dex_code", "macho_surface", "rea_adapter"]
    assert result["problems"] == []


def test_a_deployment_without_the_suite_says_not_verifiable_and_not_broken(tmp_path):
    """The deployed app ships without `tests/`, and that is not a fault in the layer.

    The two cases have to be told apart, because the difference is the whole point:
    a proving test absent because it was never shipped is a check this deployment
    cannot make, and calling it a problem is a label stronger than its evidence. A
    proving test absent from a tree that does carry the suite is a real problem, and
    the second half of this test holds that.
    """
    # A tree laid out like the deployment: the layer, the registry and the tools,
    # and no tests directory at all.
    deployed = tmp_path / "deployed"
    shutil.copytree(os.path.join(BASE_DIR, "skills"), deployed / "skills")
    (deployed / "data").mkdir()
    shutil.copyfile(os.path.join(BASE_DIR, "data", "tools.json"), deployed / "data" / "tools.json")
    shutil.copytree(os.path.join(BASE_DIR, "data", "scripts"), deployed / "data" / "scripts")

    loaded = skills.load_skills(str(deployed / "skills" / "re"))
    assert skills.tests_tree_present(str(deployed)) is False
    assert skills.validate(loaded, str(deployed)) == [], (
        "a deployment without the suite reported the layer as broken")

    unverifiable = skills.unverifiable(loaded, str(deployed))
    assert {entry["skill"] for entry in unverifiable} == {skill["name"] for skill in loaded}
    for entry in unverifiable:
        assert entry["why"], entry
        assert "not part of this deployment" in entry["why"], entry
        assert entry["check"].startswith("tests/"), entry

    # The same tree with the suite present but the named test gone: a problem.
    (deployed / "tests").mkdir()
    for skill in loaded:
        path = skill["example"]["check"].partition("::")[0]
        target = deployed / path
        target.parent.mkdir(parents=True, exist_ok=True)
        if not target.exists():
            target.write_text("# present so the file exists, empty so the function does not\n",
                              encoding="utf-8")
    missing = loaded[0]["example"]["check"].partition("::")[0]
    (deployed / missing).unlink()
    problems = skills.validate(loaded, str(deployed))
    assert any("the proving test %r does not exist" % missing in problem for problem in problems), problems
    assert not [entry for entry in skills.unverifiable(loaded, str(deployed))
                if entry["check"] == missing]


def test_the_deployment_the_app_runs_in_reports_no_problems_and_its_denominator(client):
    """What production should say: nothing wrong, and the count that makes that mean something.

    `"problems": []` alone reads as "nothing is wrong anywhere", when it can only mean
    "nothing is wrong in what was checked". So the payload carries the denominator and
    the reason beside it, and the counts have to add up to the total. This replaced an
    assertion that `unverifiable` was a list: it is a count now, and the entries it used
    to hold are under `checks`.
    """
    response = client.get("/api/skills")
    result = response.get_json().get("result", {})
    assert result["problems"] == []
    assert result["total"] == 8
    assert result["verified"] + result["unverifiable"] == result["total"]
    assert result["verified"] == 8, result["reason"]
    assert result["reason"].strip()
    assert isinstance(result["checks"]["verified"], list)
    assert isinstance(result["checks"]["unverifiable"], list)


def test_the_playbook_sends_a_hunter_to_the_layer():
    playbook = (Path(BASE_DIR) / "docs" / "HUNTING.md").read_text(encoding="utf-8")
    assert "skills/re" in playbook, "the playbook does not name the layer"
    assert "proving step" in playbook.lower()

def test_the_index_documents_every_refusal_class_the_tools_declare():
    """The doc's table is checked against the code, so a new class cannot go unlisted."""
    index = (Path(BASE_DIR) / "docs" / "REVERSE-ENGINEERING.md").read_text(encoding="utf-8")
    rows = {}
    for line in index.split("\n"):
        match = re.match(r"^\| `([a-z_]+)` \| \d+ \| (.+?) \|$", line)
        if match:
            rows[match.group(1)] = set(re.findall(r"`([a-z][a-z0-9_]+)`", match.group(2)))
    assert set(rows) == {skill["tool"] for skill in skills.load_skills()}
    for tool_id, documented in rows.items():
        declared = set(skills.tool_refusal_classes(tool_id) or [])
        assert documented == declared, (tool_id, sorted(documented ^ declared))

def test_a_planted_finding_is_caught_only_through_the_right_path():
    """The readiness review this layer has to be able to produce.

    The same obfuscated bundle, read two ways. The extractor that reads plainly
    written literals returns the table's values as if they were endpoints at the
    top level: it cannot say which call site uses one, so the entry used only by a
    function nothing references comes back as an endpoint, and it flags the bundle
    as incomplete. That is the shape of a readiness failure - a known-vulnerable
    sample reported by the wrong reader - and the test asserts both halves: what
    the wrong path gets wrong, and the endpoint the right path recovers with the
    dead one separated out.
    """
    path = write("readiness-obf.js", re_fixtures.obfuscated_bundle())

    plain = json.loads(runner.run_tool(
        os.path.join(BASE_DIR, "data", "scripts", "bundle_extract.py"),
        ["--bundle", str(path), "--json"], timeout=60)["stdout"])
    plain_values = {row["value"] for row in plain["endpoints"]}
    assert plain["string_table"]["detected"] is True
    assert plain["string_table"]["complete"] is False, "the plain reader must say it cannot see the whole set"
    assert "/debug/state" in plain_values, (
        "the plain reader reports the entry only dead code uses, which is the false positive the table "
        "decoder exists to remove")

    decoded = json.loads(runner.run_tool(
        os.path.join(BASE_DIR, "data", "scripts", "string_table_decode.py"),
        ["--bundle", str(path), "--rotation", "1", "--json"], timeout=60)["stdout"])
    assert [row["value"] for row in decoded["endpoints"]] == re_fixtures.OBF_TRUTH["reachable"]
    assert [row["value"] for row in decoded["unreachable"]] == re_fixtures.OBF_TRUTH["unreachable"]

def test_every_proving_test_actually_invokes_the_tool_it_claims_to_prove():
    """The proving_ground failure mode, guarded against mechanically.

    A test that compiles the tool, or imports it, or checks that it exits zero
    without running it on a sample, is a claim. Every proving test named by a skill
    has to reach the tool: through the runner, or as a subprocess.
    """
    for skill in skills.load_skills():
        path, _, function = skill["example"]["check"].partition("::")
        source = (Path(BASE_DIR) / path).read_text(encoding="utf-8")
        start = source.index("def %s(" % function)
        rest = source[start + 1:]
        end = rest.find("\ndef ")
        body = rest[:end if end > 0 else len(rest)]
        invokes = any(token in body for token in ("run_tool", "subprocess", "runner"))
        if not invokes and "run(" in body:
            # The file's own helper is allowed, as long as the helper reaches the runner.
            helper = source[source.index("def run("):]
            cut = helper.find("\ndef ", 1)
            helper_body = helper[:cut if cut > 0 else 1200]
            invokes = ("run_tool" in helper_body) or ("subprocess" in helper_body)
        assert invokes, "%s: %s does not invoke the tool, so it proves nothing" % (skill["name"], function)
