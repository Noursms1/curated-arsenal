"""The audit's counts come from the files, and it does not invent reachability."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

import wiring_audit  # noqa: E402


def test_every_canonical_tool_appears_once():
    """The audit covers every canonical tool exactly once.

    The expected set is the registry's own rows rather than a number written
    here. A written count is a collision queued for whoever adds the next tool:
    it fails a test that has nothing to do with their work, which is what happened
    twice on the night this was changed. What the assertion still catches is the
    thing a count was standing in for - a tool the audit missed, or one it listed
    twice.
    """
    rows = wiring_audit.audit()
    tools = json.loads((ROOT / "data" / "tools.json").read_text(encoding="utf-8"))["tools"]
    canonical = {tool["id"] for tool in tools if not tool.get("deprecated")}
    assert {row["tool"] for row in rows} == canonical
    assert len(rows) == len(canonical), "the audit lists a tool more than once"


def test_the_angle_tools_are_the_only_ones_marked_reached():
    rows = wiring_audit.audit()
    reached = {row["tool"] for row in rows if row["reached"]}
    assert reached == {
        "xss_stored", "xss_reflected", "sql_injection_error_based_time_based_boo",
        "open_redirect_advanced_30_bypass_payload", "target_secret_exposure",
        "ssrf_fetch_probe", "gql_assessor",
    }, reached


def test_a_tool_that_needs_a_file_is_not_called_reachable():
    rows = {row["tool"]: row for row in wiring_audit.audit()}
    assert rows["api_key_leak_v5"]["reached"] is False
    assert rows["api_key_leak_v5"]["shape"] == "path"
    assert "cannot hand it a path" in rows["api_key_leak_v5"]["gap"]


def test_the_ssrf_angle_names_a_tool_that_takes_a_url_positionally():
    """An angle is only wired if the runner can hand the tool its target."""
    import json

    import investigate

    assert "server_side_fetch" in investigate.QUESTIONS
    entry = investigate.QUESTIONS["server_side_fetch"][0]
    assert entry["tool"] == "ssrf_fetch_probe"
    tools = json.loads((ROOT / "data" / "tools.json").read_text())["tools"]
    tool = [t for t in tools if t["id"] == entry["tool"]][0]
    source = (ROOT / tool["file_path"]).read_text()
    assert 'nargs="?"' in source or "nargs='?'" in source, (
        "%s does not accept a bare URL, so the runner cannot pass it one" % entry["tool"])


def test_the_rotation_runs_every_question_without_naming_one():
    """A reviewer's point: an angle callable only by `--question <name>` is not rotated."""
    import argparse

    import investigate

    parser = argparse.ArgumentParser()
    # the same default the CLI uses; read from the module rather than typed here
    source = (ROOT / "scripts" / "investigate.py").read_text()
    assert 'default="all"' in source, "the rotation must be the default, not a name you type"
    assert 'for name in QUESTIONS:' in source, "the loop must iterate the question table"
    assert len(investigate.QUESTIONS) >= 6


def test_the_graphql_angle_names_a_tool_that_takes_a_url_positionally():
    import json

    import investigate

    assert "graphql_schema" in investigate.QUESTIONS
    entry = investigate.QUESTIONS["graphql_schema"][0]
    tools = json.loads((ROOT / "data" / "tools.json").read_text())["tools"]
    tool = [t for t in tools if t["id"] == entry["tool"]][0]
    source = (ROOT / tool["file_path"]).read_text()
    assert 'nargs="?"' in source or "nargs='?'" in source, (
        "%s does not accept a bare URL, so the runner cannot pass it one" % entry["tool"])
