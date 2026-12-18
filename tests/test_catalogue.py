# -*- coding: utf-8 -*-
"""The catalogue tells the truth.

These tests do not run a tool against anything. They check that the claims in
`data/tools.json` are complete, internally consistent, and bounded to targets
that cannot be a third party:

  * every tool has a one-line description and a recorded verification status
  * every tool has a test spec, and every argument in it points at loopback,
    the reserved documentation domain, or a sample file the verifier writes
  * every tool has a review file that carries its description
  * the recorded statuses match `data/tool_verification.json`

The statuses themselves are earned by `scripts/verify_tools.py`, which runs the
tools against a local target; see docs/VERIFICATION.md.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATUSES = {"works", "needs_credential", "needs_network", "broken", "untested"}
# Anything a spec may point a tool at: this machine, the reserved documentation
# domain, or nothing at all.
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1", "example.com", "www.example.com"}


def _load(path):
    with open(os.path.join(BASE_DIR, path), "r", encoding="utf-8") as handle:
        return json.load(handle)


TOOLS = _load("data/tools.json")["tools"]
SPEC = _load("data/tool_tests.json")["tools"]
VERIFICATION = {r["tool_id"]: r for r in _load("data/tool_verification.json")["results"]}
IDS = [t["id"] for t in TOOLS]


def test_every_script_is_registered():
    # A leading underscore marks a shared module the tools import, not a tool.
    on_disk = {name[:-3] for name in os.listdir(os.path.join(BASE_DIR, "data", "scripts"))
               if name.endswith(".py") and not name.startswith("_")}
    assert on_disk <= set(IDS), "scripts with no registry entry: %s" % (on_disk - set(IDS))
    for tool_id in {t["id"] for t in TOOLS} - on_disk:
        tool = next(t for t in TOOLS if t["id"] == tool_id)
        assert tool.get("merge_status") == "deprecated", tool_id
        assert tool.get("replaced_by") in on_disk, "%s points at a missing tool" % tool_id


def test_apply_registry_runs_and_rewrites_nothing(tmp_path):
    """`scripts/apply_registry.py` must run on this tree and change nothing.

    The `registry is consistent` job in CI does exactly this: copy tools.json,
    run the script, diff. Nothing under `tests/` ran the script, so a script
    that refused to start (a shared helper module in `data/scripts/` with no
    function group) kept CI red while the suite stayed green. The tree is
    copied to a temporary directory first, so a failing run cannot leave
    `data/tools.json` rewritten in the working copy.
    """
    root = tmp_path / "tree"
    for part in ("scripts/apply_registry.py", "data/tools.json"):
        target = root / part
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(os.path.join(BASE_DIR, part), str(target))
    for folder in ("data/scripts", "data/reviews"):
        (root / folder).mkdir(parents=True, exist_ok=True)
        source = os.path.join(BASE_DIR, folder)
        for name in os.listdir(source):
            if name.endswith((".py", ".md")):
                shutil.copyfile(os.path.join(source, name), str(root / folder / name))

    before = (root / "data" / "tools.json").read_bytes()
    result = subprocess.run(
        [sys.executable, str(root / "scripts" / "apply_registry.py")],
        cwd=str(root), capture_output=True, text=True, timeout=120,
    )
    assert result.returncode == 0, (
        "scripts/apply_registry.py failed with exit code %d:\n%s\n%s"
        % (result.returncode, result.stdout, result.stderr)
    )
    assert (root / "data" / "tools.json").read_bytes() == before, (
        "data/tools.json is not what scripts/apply_registry.py writes; "
        "run `python scripts/apply_registry.py` and commit the result"
    )


def test_no_tool_has_an_empty_description():
    for tool in TOOLS:
        description = (tool.get("description") or "").strip()
        assert description, "%s has no description" % tool["id"]
        assert len(description) > 30, "%s has a placeholder description" % tool["id"]
        assert "auto-generated" not in description.lower(), tool["id"]


@pytest.mark.parametrize("tool", TOOLS, ids=IDS)
def test_tool_has_a_verification_status(tool):
    verification = tool.get("verification") or {}
    assert verification.get("status") in STATUSES, tool["id"]
    assert verification.get("evidence"), "%s has no evidence line" % tool["id"]
    assert verification.get("checked"), "%s does not say when it was checked" % tool["id"]


@pytest.mark.parametrize("tool", TOOLS, ids=IDS)
def test_recorded_status_matches_the_verification_run(tool):
    recorded = VERIFICATION.get(tool["id"])
    assert recorded, "%s is missing from data/tool_verification.json" % tool["id"]
    assert tool["verification"]["status"] == recorded["status"], tool["id"]


@pytest.mark.parametrize("tool", TOOLS, ids=IDS)
def test_tool_has_a_test_spec(tool):
    assert tool["id"] in SPEC, "%s has no entry in data/tool_tests.json" % tool["id"]


def test_a_spec_never_points_at_a_third_party():
    """The smoke tests must be unable to scan anything that is not ours."""
    pattern = re.compile(r"https?://([^/\s:]+)")
    for tool_id, entry in SPEC.items():
        for token in entry.get("argv") or []:
            for host in pattern.findall(token):
                assert host in ALLOWED_HOSTS, "%s points at %s" % (tool_id, host)
        for word in (entry.get("stdin") or "").split():
            for host in pattern.findall(word):
                assert host in ALLOWED_HOSTS, "%s points at %s" % (tool_id, host)


def test_untested_tools_say_why():
    for tool_id, entry in SPEC.items():
        if entry.get("status") == "untested":
            assert entry.get("reason"), "%s is untested with no reason" % tool_id


@pytest.mark.parametrize("tool", TOOLS, ids=IDS)
def test_review_carries_the_description(tool):
    if tool["id"] != os.path.basename(tool["file_path"])[:-3]:
        pytest.skip("%s is an old id; its review is the canonical tool's" % tool["id"])
    path = os.path.join(BASE_DIR, tool["review_path"])
    assert os.path.isfile(path), "%s has no review" % tool["id"]
    text = open(path, "r", encoding="utf-8", errors="replace").read()
    assert tool["description"].split(". ")[0] in text, tool["id"]


def test_deprecated_tools_still_resolve():
    by_id = {t["id"]: t for t in TOOLS}
    for tool in TOOLS:
        if tool.get("merge_status") == "deprecated":
            assert tool["replaced_by"] in by_id, tool["id"]
            assert not by_id[tool["replaced_by"]].get("deprecated"), tool["id"]


def test_verification_summary_is_not_a_comfortable_lie():
    """The point of the exercise: the catalogue has to show the failures too."""
    statuses = {t["verification"]["status"] for t in TOOLS}
    assert "broken" in statuses or "untested" in statuses
    broken = [t["id"] for t in TOOLS if t["verification"]["status"] == "broken"]
    for tool_id in broken:
        assert VERIFICATION[tool_id]["evidence"], tool_id
