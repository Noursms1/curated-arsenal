"""The three intentional failing cases, written before any of the system exists.

The owner's order (29 Dec 2026) is fixtures first: three cases that must fail, each by its
own named reason, before the map, the boundary registry or the gate is built.

    case 1  a change to engine/inventory.py whose manifest omits app.py
            must fail with `mandatory_path_missing`, naming app.py
    case 2  a new scope rule with no registered sentence
            must fail with `scope_rule_without_registered_sentence`, naming the rule id
    case 3  a game constant changed with no inventory row        (People-and-empires,
            must fail with `constant_without_inventory_row`      proposals/impact_closure/)

Two of the three live here. The third is the portability case and lives in the repository
whose constants are not Python; `tests/fixtures/impact_closure/README.md` says where and
what it expects.

`FAILS BY THE NAMED REASON` is the acceptance criterion, so it is what these tests assert.
A case does not pass by failing: it passes when the check answers with this code and this
subject. `check_absent`, `check_unreadable` and `fixture_stale` are failures of their own
and are never read as a caught case.

Today no check exists, so each case is recorded as an expected failure whose reason is the
code it waits for (`pytest -rx tests/test_impact_closure_fixtures.py` prints them). The
xfail is raised inside the test rather than declared on it, so the day a check exists the
assertion runs for real: a gate that exists and answers the wrong thing is a red test, not
an expected one.

The precondition tests run today and pass. They are what makes each case real instead of
invented, and the first one is the part that would have caught `deployment_handle`: app.py
is in the closure of engine/inventory.py because the child is started by module name, which
no import graph sees.
"""
from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CASES = os.path.join(HERE, "fixtures", "impact_closure")

CLOSURE_CHECK = ["scripts/impact_closure.py", "--check"]
SENTENCE_CHECK = ["scripts/scope_sentences.py", "--check"]


def _case(name):
    """The four files a case is made of, as data."""
    base = os.path.join(CASES, name)
    out = {"base": base}
    for key in ("change", "changed", "manifest", "expected", "register"):
        path = os.path.join(base, key + ".json")
        if os.path.exists(path):
            with open(path, encoding="utf-8") as handle:
                out[key] = json.load(handle)
    return out


def _copy_tree(destination):
    """The repository as it stands, without the things git rewrites by itself."""
    shutil.copytree(ROOT, destination,
                    ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc", ".pytest_cache"))
    return destination


def _apply(tree, edit):
    """Apply one anchored edit, and refuse a case whose anchor has moved.

    A fixture that edits a file by line number rots the first time the file grows above
    it, and rots silently: the edit lands somewhere else and the case tests nothing. So
    the anchor has to occur exactly once, and when it does not the failure is `fixture_stale`
    rather than whatever the check would have said about a tree nobody meant to build.
    """
    path = os.path.join(tree, edit["file"])
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    found = text.count(edit["find"])
    if found != 1:
        raise AssertionError(
            "fixture_stale: the anchor %r occurs %d times in %s, not once; re-anchor the case "
            "before it can say anything about a check"
            % (edit["find"].strip().splitlines()[0][:70], found, edit["file"]))
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text.replace(edit["find"], edit["replace"]))


def _run(tree, argv):
    """Run a check against a tree and read its verdict.

    A check that is not in the tree answers `check_absent`, and a check that printed
    something other than a verdict answers `check_unreadable`. Both are kept apart from the
    case's own code so a red case cannot be mistaken for a caught one.
    """
    script = os.path.join(tree, argv[0])
    if not os.path.exists(script):
        return {"code": "check_absent", "detail": "%s is not in the tree" % argv[0]}
    proc = subprocess.run([sys.executable, script] + argv[1:] + ["--tree", tree, "--json"],
                          cwd=tree, capture_output=True, text=True, timeout=600)
    text = (proc.stdout or "").strip()
    try:
        verdict = json.loads(text)
    except ValueError:
        return {"code": "check_unreadable",
                "detail": "%s exited %d; stdout %r; stderr %r"
                          % (argv[0], proc.returncode, text[:400], (proc.stderr or "").strip()[:400])}
    verdict["exit"] = proc.returncode
    return verdict


def _assert_named_failure(case, verdict, subject):
    expected = case["expected"]
    if verdict.get("code") == "check_absent":
        pytest.xfail("%s: %s" % (expected["code"], expected["needs"]))
    assert verdict.get("code") == expected["code"], (
        "%s must fail with %s naming %s; the check answered %s (%s)"
        % (expected["case"], expected["code"], expected[subject],
           verdict.get("code"), verdict.get("detail")))
    assert expected[subject] in json.dumps(verdict), (
        "the failure must name %s: %r" % (expected[subject], verdict))
    assert verdict.get("exit", 1) != 0, "a rejected case exits non-zero: %r" % (verdict,)


# --------------------------------------------------------------------------- case 1


def test_case_1_app_py_is_in_the_closure_and_no_import_puts_it_there():
    """The precondition: the link is real today, and it is invisible to an import graph.

    This is the deployment_handle path in its own words. engine/inventory.py is imported by
    engine/inventory_child.py; app.py starts that child by module name and builds the job it
    reads. Nothing imports app.py's link, so a map built from imports stops one file short of
    the producer - which is why app.py is a mandatory path and why the case below is about
    the manifest, not about the code.
    """
    with open(os.path.join(ROOT, "app.py"), encoding="utf-8") as handle:
        app = handle.read()
    assert 'INVENTORY_CHILD_MODULE = "engine.inventory_child"' in app, \
        "app.py no longer names the child by module; re-anchor case 1"
    assert "module=INVENTORY_CHILD_MODULE" in app, \
        "app.py no longer starts the child through run_tool(module=...); re-anchor case 1"
    assert '"declared_handle": declared_handle' in app, \
        "app.py no longer builds the job's declared_handle; re-anchor case 1"
    assert "import engine.inventory_child" not in app, \
        "app.py now imports the child, so the link is visible to an import graph and the case has to be restated"
    with open(os.path.join(ROOT, "engine", "inventory_child.py"), encoding="utf-8") as handle:
        child = handle.read()
    assert "from . import inventory" in child, \
        "the child no longer imports engine.inventory; re-anchor case 1"
    assert 'declared_handle=job.get("declared_handle")' in child, \
        "the child no longer passes the declared handle from the job; re-anchor case 1"
    assert "deployment_handle" not in child, (
        "the child carries the deployment's handle again; the job-field boundary case 1 "
        "encodes is no longer the one the code has")


def test_case_1_a_manifest_that_omits_app_py_fails_with_the_path_named(tmp_path):
    case = _case("case_1_manifest_omits_app")
    tree = _copy_tree(str(tmp_path / "tree"))
    _apply(tree, case["change"])
    verdict = _run(tree, CLOSURE_CHECK + ["--changed", os.path.join(case["base"], "changed.json"),
                                          "--manifest", os.path.join(case["base"], "manifest.json")])
    _assert_named_failure(case, verdict, "path")


# --------------------------------------------------------------------------- case 2


def _emitted_rule_ids(tree):
    """Every rule id engine/program_scope.py can emit, read from its own syntax tree.

    Two shapes carry an id: a `refusal("<id>", ...)` call, and the `{"id": "<id>"}` rows
    rules_for() returns. Both are read, because a rule that is registered but never emitted
    and a rule that is emitted but never registered are different mistakes.
    """
    path = os.path.join(tree, "engine", "program_scope.py")
    with open(path, encoding="utf-8") as handle:
        module = ast.parse(handle.read())
    ids = set()
    for node in ast.walk(module):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id == "refusal" and node.args:
            first = node.args[0]
            if isinstance(first, ast.Constant) and isinstance(first.value, str):
                ids.add(first.value)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values):
                if isinstance(key, ast.Constant) and key.value == "id" \
                        and isinstance(value, ast.Constant) and isinstance(value.value, str):
                    ids.add(value.value)
    return ids


def _rules_for_named():
    """The ids rules_for() names for the program these rules belong to."""
    if ROOT not in sys.path:
        sys.path.insert(0, ROOT)
    from engine import program_scope
    return {row["id"] for row in program_scope.rules_for("amazonvrp")}


def test_case_2_every_rule_the_module_can_emit_is_in_the_register_today():
    """The precondition: today's register is complete, so the only difference in case 2 is the new rule.

    This is the invariant in its smallest form - a rule that the module can emit and the
    register does not carry is the failure - and it is the reason the case is worth writing:
    the check it waits for is this comparison, run against a tree that has the new rule in it.
    """
    case = _case("case_2_scope_rule_without_sentence")
    registered = {row["id"] for row in case["register"]["rules"]}
    emitted = _emitted_rule_ids(ROOT)
    assert emitted == registered, (
        "the fixture's register and the module disagree before the case is applied: "
        "emitted but unregistered %s, registered but not emitted %s"
        % (sorted(emitted - registered), sorted(registered - emitted)))


def test_case_2_the_register_classifies_every_id_it_carries():
    """The precondition the classification buys: a row's kind and its presence in rules_for agree.

    `aws_ip_space_unread` is emitted and is not in `rules_for`, and that is deliberate: it is
    the state of `aws_ip_space` when the ranges could not be read, not an exclusion a policy
    states. `CLASSIFICATION.md` beside the case says why. A register that listed it as a rule
    would be claiming a policy sentence that does not exist; one that dropped it would be
    missing an id the module can emit. So the row carries its kind, and this asserts the three
    kinds against the code as it stands.
    """
    case = _case("case_2_scope_rule_without_sentence")
    named = _rules_for_named()
    for row in case["register"]["rules"]:
        kind = row["kind"]
        if kind in ("policy_rule", "app_addition"):
            assert row["id"] in named, (
                "%s is registered as %s and rules_for does not name it" % (row["id"], kind))
        elif kind == "rule_state":
            assert row["id"] not in named, (
                "%s is registered as a state and rules_for names it, so it is a rule" % row["id"])
            assert row.get("parent_rule") in named, (
                "%s is a state of %r, which is not a rule rules_for names"
                % (row["id"], row.get("parent_rule")))
        else:
            raise AssertionError("%s carries the kind %r, which is not one of the three"
                                 % (row["id"], kind))


def test_case_2_a_new_rule_without_a_registered_sentence_fails_with_the_rule_named(tmp_path):
    case = _case("case_2_scope_rule_without_sentence")
    tree = _copy_tree(str(tmp_path / "tree"))
    _apply(tree, case["change"])
    verdict = _run(tree, SENTENCE_CHECK + ["--register",
                                           os.path.join(case["base"], "register.json")])
    _assert_named_failure(case, verdict, "rule")
