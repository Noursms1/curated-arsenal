# -*- coding: utf-8 -*-
"""The guard: every place a tool starts is a place the operation set is checked.

This is the third item of A-5, and it is the one that keeps the second item true. The
review found documents that described a rule nothing enforced; the answer here is not
a better document but a test that reads the code:

  * every site in `app.py` that starts a registered tool is covered - it goes through
    `_run_one`, which refuses before it starts anything, or its own function consults
    the caller's operation set first;
  * `runner.run_tool` is called only from those places, so a new route cannot start a
    tool behind the check by calling the runner directly;
  * the inventory in `docs/ROUTE-SCOPE.md` is the one the code produces;
  * and the guard bites: a synthetic module with an unchecked start is reported.
"""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap

from conftest import BASE_DIR

sys.path.insert(0, os.path.join(BASE_DIR, "scripts"))

import route_scope  # noqa: E402


def test_no_tool_start_site_is_unclassified():
    """The four states, and the one that fails: a start nobody placed."""
    sites = route_scope.collect()
    assert sites, "the walk found no tool-start site at all"
    unknown = [site for site in sites if route_scope.classify(site) == "unknown"]
    assert not unknown, (
        "a tool starts and nobody classified it: %s"
        % ", ".join("app.py:%d in %s" % (site["line"], site["function"]) for site in unknown))
    states = {route_scope.classify(site) for site in sites}
    assert states <= set(route_scope.STATES), states


def test_the_runner_is_called_only_from_the_dispatch_point_or_a_checked_function():
    sites = route_scope.collect()
    runners = [site for site in sites if site["kind"] == "runner"]
    assert runners, "the walk found no runner call"
    for site in runners:
        assert site["function"] in ("_run_one", "_recon_child_report"), site
        assert route_scope.classify(site) in ("central", "passed", "none"), site


def test_the_inventory_is_current():
    result = subprocess.run(
        [sys.executable, os.path.join(BASE_DIR, "scripts", "route_scope.py"), "--check"],
        capture_output=True, text=True, cwd=BASE_DIR)
    assert result.returncode == 0, result.stdout + result.stderr


def test_the_guard_bites_on_an_unchecked_start(tmp_path):
    """A start nobody classified is reported, which is the whole point."""
    source = textwrap.dedent('''
        def a_route_that_forgot():
            return runner.run_tool("script", [])

        def _run_one(tool, argv):
            allowed = ops.tools_for("label")
            return runner.run_tool("script", [])
    ''')
    path = tmp_path / "fake_app.py"
    path.write_text(source, encoding="utf-8")
    sites = route_scope.collect(str(path))
    unknown = [site for site in sites if route_scope.classify(site) == "unknown"]
    assert [site["function"] for site in unknown] == ["a_route_that_forgot"]


def test_a_disagreement_with_an_outside_measurement_is_a_named_refusal(tmp_path):
    """Two counts that disagree are a question, not two numbers kept side by side."""
    import json

    sites = route_scope.collect()
    counts = route_scope.summary(sites)
    path = tmp_path / "cross.json"
    path.write_text(json.dumps({"dispatch_sites": counts["dispatch_sites"] + 1,
                                "sha": "abc1234"}), encoding="utf-8")
    problems = route_scope.cross_check(counts, str(path))
    assert problems, "a different count was accepted"
    assert "abc1234" in problems[0]
    path.write_text(json.dumps({"dispatch_sites": counts["dispatch_sites"],
                                "sha": "abc1234"}), encoding="utf-8")
    assert route_scope.cross_check(counts, str(path)) == []
