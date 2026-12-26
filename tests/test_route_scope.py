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


def test_every_runner_call_is_a_classified_site():
    """No runner call is left unplaced: central, passed, or declared by name."""
    sites = route_scope.collect()
    runners = [site for site in sites if site["kind"] == "runner"]
    assert runners, "the walk found no runner call"
    for site in runners:
        assert route_scope.classify(site) in ("central", "passed", "declared"), site


def test_classify_reads_the_call_and_not_the_file():
    """A script's state comes from what its call passes, not from which file it is in.

    The file list used to decide this, so a script that handed the runner a real scope list
    was counted as having none - a number wider than its evidence. This fails the moment
    classify goes back to reading the file.
    """
    declared_file = sorted(route_scope.DECLARED_OPERATOR_TOOLS)[0]
    passing = {"file": declared_file, "function": "run_one", "line": 1,
               "kind": "runner", "passes_scope": True, "checks_ops": True}
    silent = dict(passing, passes_scope=False)
    stranger = dict(passing, file="scripts/not_declared.py", passes_scope=False)
    assert route_scope.classify(passing) == "passed", (
        "a call that passes a scope list is evidence, and the declaration is not needed")
    assert route_scope.classify(silent) == "declared"
    assert route_scope.classify(stranger) == "unknown"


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


def test_the_tree_hash_is_the_same_for_the_same_tree(tmp_path):
    """The document carries a hash of the bytes it measured, not a commit it cannot know."""
    first = route_scope.tree_hash()
    assert len(first) == 16 and all(character in "0123456789abcdef" for character in first)
    assert route_scope.tree_hash() == first, "the hash is not a function of the tree"


def test_the_document_states_its_population_and_its_hash():
    text = open(os.path.join(BASE_DIR, "docs", "ROUTE-SCOPE.md"), encoding="utf-8").read()
    counts = route_scope.summary(route_scope.collect())
    assert "generator version" in text
    assert route_scope.tree_hash() in text
    assert "the whole tree" in text
    assert "%d sites here" % counts["total"] in text


def test_a_disagreement_with_the_outside_measurement_is_a_named_refusal(tmp_path):
    """Two counts that disagree are a question, not two numbers kept side by side."""
    import json

    counts = route_scope.summary(route_scope.collect())
    path = tmp_path / "cross.json"
    path.write_text(json.dumps({"sites": counts["total"] + 1, "sha": "abc1234"}),
                    encoding="utf-8")
    problems = route_scope.cross_check(counts, str(path))
    assert problems, "a different count was accepted"
    assert "abc1234" in problems[0]
    path.write_text(json.dumps({"sites": counts["total"], "sha": "abc1234"}), encoding="utf-8")
    assert route_scope.cross_check(counts, str(path)) == []


def test_the_pipeline_reads_the_hosts_its_plan_names():
    """The pipeline's start hands the child a scope list read from its own arguments.

    The debt the walk named was that nothing held during a pipeline run: the plan's
    checks ran before the tool started. `scope_hosts_for` is the reading, and the
    generator's classification of that site as `passed` is what proves the call site
    hands it over - a test that only called the helper would not.
    """
    from engine import pipeline

    assert pipeline.scope_hosts_for(["https://in-scope.test/x"], ["in-scope.test"]) == (
        ["in-scope.test"], [])
    assert pipeline.scope_hosts_for(["one.test", "https://two.test/x"], ["one.test"]) == (
        ["one.test"], ["two.test"])
    assert pipeline.scope_hosts_for([], ["one.test"]) == ([], [])
    assert pipeline.scope_hosts_for(["./local-file.apk"], ["one.test"]) == ([], [])

    site = [row for row in route_scope.collect()
            if row["file"] == "engine/pipeline.py" and row["kind"] == "runner"]
    assert site, "the pipeline's start is not in the walk"
    assert route_scope.classify(site[0]) == "passed", site[0]


def test_every_site_has_its_own_identity():
    """Path, function and call target, with an ordinal: never a line number."""
    sites = route_scope.collect()
    identities = [site["identity"] for site in sites]
    assert len(identities) == len(set(identities)), "two sites share an identity"
    for site in sites:
        assert "::" in site["identity"]
        assert str(site["line"]) not in site["identity"].split("::")[0]


def test_the_set_comparison_names_a_site_only_one_instrument_sees(tmp_path):
    """A site present in one list and absent from the other is a named discrepancy."""
    sites = route_scope.collect()
    ours = [{"identity": site["identity"], "state": route_scope.classify(site)} for site in sites]
    theirs = [dict(row) for row in ours[:-1]]
    theirs.append({"identity": "engine/elsewhere.py::other::run_tool#1", "reached": True})
    problems, rows = route_scope.compare_sets(ours, theirs, "blackbox routes")
    assert any("only blackbox routes sees this start" in problem for problem in problems)
    assert any("only the generator sees this start" in problem for problem in problems)
    assert len(rows) == len(ours) - 1

    clean, rows = route_scope.compare_sets(ours, ours, "blackbox routes")
    assert clean == [] and len(rows) == len(ours)


def test_the_emitted_sites_carry_the_classification_and_the_identity(tmp_path):
    sites = route_scope.collect()
    path = tmp_path / "sites.json"
    document = route_scope.emit(sites, str(path))
    assert len(document["sites"]) == len(sites)
    assert all(row["state"] in route_scope.STATES for row in document["sites"])
    assert document["generator_version"] == route_scope.GENERATOR_VERSION
    assert document["tree_hash"] == route_scope.tree_hash()
