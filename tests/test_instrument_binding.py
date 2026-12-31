# -*- coding: utf-8 -*-
"""The instrument binding: the subject of the measurement, and what it takes to move it.

The plan's `code` list names the instrument - the planner, the guard, the runner, the
controls, the matrix. It does not name a single tool. So before this binding existed, a
later commit could edit a measured tool and re-seal the registry's `code_sha256`, leave the
eight code paths and the fixtures alone, pass CI, and run under an approval that named a
tool nobody had seen. The approval bound the instrument and left the subject mutable.

These tests use a small tree of their own rather than the repository: the point is that a
tool's bytes, the registry's bytes, a local dependency and the manifest itself each have
their own way of being refused, and a five-file tree can move each one on its own.
"""
from __future__ import annotations

import json
import os
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

from engine import run_evidence, run_plan  # noqa: E402


def _git(root):
    environment = dict(os.environ)
    environment.update({"GIT_AUTHOR_NAME": "test", "GIT_AUTHOR_EMAIL": "test@example.invalid",
                        "GIT_COMMITTER_NAME": "test",
                        "GIT_COMMITTER_EMAIL": "test@example.invalid"})
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True,
                          text=True, env=environment)
    if head.returncode == 0 and head.stdout.strip():
        return head.stdout.strip()
    for command in (["init", "-q"], ["add", "-A"], ["commit", "-qm", "tree"]):
        git = ["git", "-C", str(root)]
        if command[0] == "commit":
            git.extend(["-c", "commit.gpgsign=false"])
        subprocess.run(git + command, check=True, capture_output=True, env=environment)
    return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
                          capture_output=True, text=True, env=environment).stdout.strip()


def _tree(tmp_path):
    """A tree with a registry, three tools, a shared helper and a wordlist one tool reads."""
    root = tmp_path / "tree"
    for folder in ("data/scripts", "data/wordlists", "engine", "scripts"):
        (root / folder).mkdir(parents=True, exist_ok=True)
    (root / "scripts" / "benchmark.py").write_text("# the instrument's own path\n")
    (root / "data" / "scripts" / "_helper.py").write_text("RULES = 'shared'\n")
    (root / "data" / "scripts" / "alpha.py").write_text(
        "import _helper\nprint(_helper.RULES)\n")
    (root / "data" / "scripts" / "beta.py").write_text("print('beta')\n")
    (root / "data" / "scripts" / "gamma.py").write_text(
        "open('data/wordlists/words.list').read()\n")
    (root / "data" / "wordlists" / "words.list").write_text("a\nb\n")
    registry = {"tools": [
        {"id": "alpha", "file_path": "data/scripts/alpha.py"},
        {"id": "beta", "file_path": "data/scripts/beta.py"},
        {"id": "beta_twin", "file_path": "data/scripts/beta.py"},
        {"id": "gamma", "file_path": "data/scripts/gamma.py"},
    ]}
    (root / "data" / "tools.json").write_text(json.dumps(registry, indent=2) + "\n")
    return root


def _step(tool, side="positive"):
    return {"kind": "measure_control", "tool": tool, "side": side,
            "expect": run_plan.EXPECT[side], "input": {"served": "/%s?q=1" % tool},
            "timeout_s": 5, "expects_connection": True}


def _plan(root, steps=None, **overrides):
    steps = steps if steps is not None else [_step("alpha"), _step("beta", "negative")]
    positives = sum(1 for step in steps if step["side"] == "positive")
    negatives = len(steps) - positives
    instrument = overrides.pop("instrument_sha256",
                               run_plan.instrument_hash(run_plan.instrument_manifest(str(root))))
    document = {
        "plan_version": run_plan.PLAN_VERSION,
        "schema": run_plan.SCHEMA,
        "kind": "benchmark",
        "code_commit": _git(root),
        "dataset": run_plan.BENCHMARK_DATASET,
        "code": [{"path": "scripts/benchmark.py",
                  "sha256": run_plan.file_hash(str(root / "scripts" / "benchmark.py"))}],
        "instrument_sha256": instrument,
        "environment": run_plan.environment(),
        "fixture_set_hash": run_plan.fixture_set_hash(steps),
        "steps": steps,
        "denominators": {"positives": positives, "negatives": negatives,
                         "samples": positives + negatives},
        "network": {"mode": "local_only", "scope": ["127.0.0.1"],
                    "expected_hosts": ["127.0.0.1"],
                    "expected_connections": positives + negatives,
                    "expected_requests": positives + negatives,
                    "request_unit": "tool_invocation"},
        "writes": [{"path": "docs/BENCHMARK.md", "kind": "report"},
                   {"path": "docs/runs/<plan>/plan.json", "kind": "plan"},
                   {"path": "docs/runs/<plan>/instrument.json", "kind": "instrument"},
                   {"path": "docs/runs/<plan>/actual.json", "kind": "execution record"}],
        "attempts": {"path": "docs/runs/<plan>/attempts/"},
        "release_conditions": [dict(row) for row in run_plan.RELEASE_CONDITIONS],
        "guard_row_counts": {"stop_conditions": len(run_plan.STOP_CONDITIONS),
                             "release_conditions": len(run_plan.RELEASE_CONDITIONS)},
        "secrets": [],
        "stop_conditions": [dict(condition) for condition in run_plan.STOP_CONDITIONS],
    }
    document.update(overrides)
    return run_plan.seal(document)


def _ready(tmp_path, root, **overrides):
    """A plan stored with its manifest, and the directory they live in."""
    plan = _plan(root, **overrides)
    directory = str(tmp_path / "plans")
    run_plan.save(plan, directory=directory, root=str(root))
    run_evidence.approve(plan, "Nour", directory=directory, root=str(root))
    return plan, directory


def _reseal_registry(root, tool_id):
    """What a careful developer does after editing a tool: update the recorded hash."""
    path = root / "data" / "tools.json"
    payload = json.loads(path.read_text())
    for tool in payload["tools"]:
        if tool["id"] == tool_id:
            tool["code_sha256"] = run_plan.file_hash(
                str(root / tool["file_path"]))
    path.write_text(json.dumps(payload, indent=2) + "\n")


def _codes(found):
    return [entry["code"] for entry in found]


# --------------------------------------------------------------------------
# The manifest itself
# --------------------------------------------------------------------------
def test_the_manifest_hashes_each_script_from_its_bytes_not_from_the_registry(tmp_path):
    """The registry's `code_sha256` is a record, not a measurement.

    A commit that edits a tool and re-seals the registry leaves the registry consistent and
    the script different. If the manifest copied the recorded value, it would vouch for the
    edit; it hashes the bytes, so it cannot.
    """
    root = _tree(tmp_path)
    _reseal_registry(root, "alpha")
    recorded = [tool for tool in json.loads((root / "data" / "tools.json").read_text())["tools"]
                if tool["id"] == "alpha"][0]["code_sha256"]
    manifest = run_plan.instrument_manifest(str(root))
    entry = [item for item in manifest["entries"] if item["id"] == "alpha"][0]
    assert entry["code_sha256"] == recorded
    # Now edit the script and re-seal only the registry's record for it: the manifest still
    # reports the bytes, and the two no longer agree.
    (root / "data" / "scripts" / "alpha.py").write_text("print('changed')\n")
    _reseal_registry(root, "alpha")
    manifest = run_plan.instrument_manifest(str(root))
    entry = [item for item in manifest["entries"] if item["id"] == "alpha"][0]
    assert entry["code_sha256"] == run_plan.file_hash(str(root / "data" / "scripts" / "alpha.py"))
    assert run_plan.instrument_problems(manifest) == []


def test_one_script_may_serve_two_ids_and_two_hashes_for_one_path_is_refused(tmp_path):
    """175 records name 172 scripts, so a repeated path is normal. Two hashes for one path
    is two claims about one file, and one of them is wrong."""
    root = _tree(tmp_path)
    manifest = run_plan.instrument_manifest(str(root))
    paths = [entry["path"] for entry in manifest["entries"]]
    assert paths.count("data/scripts/beta.py") == 2
    assert run_plan.instrument_problems(manifest) == []
    broken = json.loads(json.dumps(manifest))
    for entry in broken["entries"]:
        if entry["id"] == "beta_twin":
            entry["code_sha256"] = "0" * 64
    codes = _codes(run_plan.instrument_problems(broken))
    assert "instrument_path_conflict" in codes


def test_a_manifest_is_refused_for_a_duplicate_id_or_an_unsorted_list(tmp_path):
    root = _tree(tmp_path)
    manifest = run_plan.instrument_manifest(str(root))
    doubled = json.loads(json.dumps(manifest))
    doubled["entries"].append(dict(doubled["entries"][0]))
    assert "instrument_duplicate_id" in _codes(run_plan.instrument_problems(doubled))
    shuffled = json.loads(json.dumps(manifest))
    shuffled["entries"] = list(reversed(shuffled["entries"]))
    assert "instrument_order" in _codes(run_plan.instrument_problems(shuffled))


def test_the_manifest_binds_the_local_modules_and_data_files_the_scripts_reach(tmp_path):
    """A script hash does not bind the helper it imports or the wordlist it reads."""
    root = _tree(tmp_path)
    manifest = run_plan.instrument_manifest(str(root))
    dependencies = {entry["path"] for entry in manifest["dependencies"]}
    assert "data/scripts/_helper.py" in dependencies
    assert "data/wordlists/words.list" in dependencies
    assert manifest["registry_sha256"] == run_plan.file_hash(str(root / "data" / "tools.json"))


# --------------------------------------------------------------------------
# The refusals, before the work
# --------------------------------------------------------------------------
def test_a_newer_commit_that_edits_a_tool_and_reseals_it_is_refused_before_the_work(tmp_path):
    """The case the whole binding exists for: the tool moves, the instrument does not.

    The eight code paths and the fixtures are untouched, the registry is consistent with the
    new bytes, and CI on that commit is green. The plan still names the tool's old hash, so
    the run is refused before a single sample, and the refusal names the tool.
    """
    root = _tree(tmp_path)
    plan, directory = _ready(tmp_path, root)
    (root / "data" / "scripts" / "alpha.py").write_text("print('a tool that changed')\n")
    _reseal_registry(root, "alpha")
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=directory, root=str(root))
    assert refused.value.code == "instrument_changed"
    assert "alpha" in refused.value.detail
    assert "data/scripts/alpha.py" in refused.value.detail


def test_a_registry_change_with_no_script_change_is_refused(tmp_path):
    """Config, argv, a path: the script is the same file and the registry is not the same
    bytes, so a run that reads the registry to decide what to start is measuring something
    else."""
    root = _tree(tmp_path)
    plan, directory = _ready(tmp_path, root)
    payload = json.loads((root / "data" / "tools.json").read_text())
    payload["tools"][0]["argv"] = ["--extra"]
    (root / "data" / "tools.json").write_text(json.dumps(payload, indent=2) + "\n")
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=directory, root=str(root))
    assert refused.value.code == "instrument_changed"
    assert "data/tools.json" in refused.value.detail


def test_a_dependency_that_changed_is_refused(tmp_path):
    """The helper module a tool imports is bound with the tool, because a script hash alone
    does not say what the script does."""
    root = _tree(tmp_path)
    plan, directory = _ready(tmp_path, root)
    (root / "data" / "scripts" / "_helper.py").write_text("RULES = 'changed'\n")
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=directory, root=str(root))
    assert refused.value.code == "instrument_changed"
    assert "_helper.py" in refused.value.detail


def test_an_edit_to_the_manifest_is_refused_before_the_work(tmp_path):
    """The manifest is bound by the hash in the plan: replacing it with one that describes
    the new tree does not make the new tree the approved one."""
    root = _tree(tmp_path)
    plan, directory = _ready(tmp_path, root)
    path = os.path.join(directory, plan["plan_sha256"], run_plan.INSTRUMENT_NAME)
    manifest = json.load(open(path, encoding="utf-8"))
    manifest["entries"][0]["code_sha256"] = "0" * 64
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=directory, root=str(root))
    assert refused.value.code == "instrument_changed"
    assert "edited or replaced" in refused.value.detail


def test_a_missing_manifest_is_refused_before_the_work(tmp_path):
    """A plan whose manifest is not beside it cannot be checked, and 'cannot be checked' is
    not 'was fine'."""
    root = _tree(tmp_path)
    plan, directory = _ready(tmp_path, root)
    os.remove(os.path.join(directory, plan["plan_sha256"], run_plan.INSTRUMENT_NAME))
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=directory, root=str(root))
    assert refused.value.code == "instrument_changed"
    assert "not there" in refused.value.detail


def test_a_tool_in_the_steps_that_is_not_in_the_manifest_is_refused(tmp_path):
    """A plan that measures with a tool the manifest does not cover binds an instrument
    narrower than the run."""
    root = _tree(tmp_path)
    plan = _plan(root, steps=[_step("alpha"), _step("a_tool_that_is_not_registered", "negative")])
    directory = str(tmp_path / "plans")
    run_plan.save(plan, directory=directory, root=str(root))
    run_evidence.approve(plan, "Nour", directory=directory, root=str(root))
    with pytest.raises(run_evidence.EvidenceError) as refused:
        run_evidence.authorise(plan, directory=directory, root=str(root))
    assert refused.value.code == "instrument_changed"
    assert "a_tool_that_is_not_registered" in refused.value.detail


# --------------------------------------------------------------------------
# After the work, and in the plan itself
# --------------------------------------------------------------------------
def test_a_tool_that_changes_after_the_work_is_a_deviation_not_a_silence(tmp_path):
    """The after-the-work check is the same one: `compare()` starts from `preflight()`, so a
    tool that moved while the samples ran is a stop condition on the record."""
    root = _tree(tmp_path)
    plan, directory = _ready(tmp_path, root)
    (root / "data" / "scripts" / "beta.py").write_text("print('moved during the run')\n")
    deviations = run_evidence.preflight(plan, str(root), directory)
    codes = [entry["code"] for entry in deviations]
    assert "instrument_changed" in codes
    # One script serves two ids in this tree, so the same moved file is named twice - once
    # per tool that measures with it. Both are stop conditions.
    moved = [entry for entry in deviations if entry["code"] == "instrument_changed"]
    assert moved and {entry["action"] for entry in moved} == {"stop"}
    assert "beta" in " ".join(entry["detail"] for entry in moved)


def test_a_plan_without_an_instrument_hash_is_refused_and_not_as_a_stale_hash(tmp_path):
    """A plan can be perfectly sealed and bind no subject at all. That is a different fact
    from a plan whose hash no longer describes it, and the codes say so."""
    root = _tree(tmp_path)
    plan = _plan(root)
    del plan["instrument_sha256"]
    sealed = run_plan.seal(plan)
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.validate(sealed, root=str(root))
    assert refused.value.code == "instrument_missing"
    # The other fact, for contrast: the same plan edited after sealing is a stale hash, and
    # the two refusals are different codes because they are different mistakes.
    edited = _plan(root)
    edited["code_commit"] = "0" * 40
    with pytest.raises(run_plan.PlanError) as stale:
        run_plan.validate(edited, root=str(root))
    assert stale.value.code == "plan_hash_stale"
    assert stale.value.code != refused.value.code


def test_the_stop_condition_is_in_the_plan_and_the_environment_one_is_too():
    """Both new rows are declared by the plan itself, so a reader of the plan sees the
    conditions it stops on without reading this code."""
    codes = [row["code"] for row in run_plan.STOP_CONDITIONS]
    assert "instrument_changed" in codes
    assert "environment_changed" in codes
    assert len(codes) == 22, "twenty rows, plus instrument_changed and environment_changed"
    assert len(set(codes)) == len(codes)


def test_a_plan_saved_beside_a_changed_tool_refuses_to_be_stored(tmp_path):
    """Between building a plan and storing it, a tool can change. The plan's instrument hash
    is then not the tree's, and the plan is refused rather than stored as a claim about a
    tree that no longer exists."""
    root = _tree(tmp_path)
    plan = _plan(root)
    (root / "data" / "scripts" / "gamma.py").write_text("print('changed before saving')\n")
    with pytest.raises(run_plan.PlanError) as refused:
        run_plan.save(plan, directory=str(tmp_path / "plans"), root=str(root))
    assert refused.value.code == "instrument_stale"
