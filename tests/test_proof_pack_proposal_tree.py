# -*- coding: utf-8 -*-
"""The proposal's tree rule, against a real git repository and no network.

The rule: the proposal commit's parent is the previous proposal head, and its tree is
the base tree pinned by SHA with only this run's generated files over it. Every
behaviour below is a consequence of that, and each one is checked here rather than
asserted in a comment.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)
if os.path.join(ROOT, "scripts") not in sys.path:
    sys.path.insert(0, os.path.join(ROOT, "scripts"))

from scripts import proof_pack_proposal_tree as tree_rule  # noqa: E402
import proof_pack_generated_changes as generated  # noqa: E402


def _git(repo, *args):
    result = subprocess.run(["git", "-C", repo, "-c", "user.name=t", "-c", "user.email=t@t", *args],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


def _write(repo, path, text):
    full = os.path.join(repo, path)
    os.makedirs(os.path.dirname(full) or repo, exist_ok=True)
    with open(full, "w", encoding="utf-8") as handle:
        handle.write(text)


def _read(repo, ref, path):
    result = subprocess.run(["git", "-C", repo, "show", "%s:%s" % (ref, path)],
                            capture_output=True, text=True, timeout=60)
    return result.stdout if result.returncode == 0 else None


def _fixture(tmp_path):
    """A base, a previous proposal that drifted, and this run's worktree."""
    repo = str(tmp_path / "repo")
    os.makedirs(repo)
    _git(repo, "init", "-q")
    # The base: a file the run never touches, one it once overlaid, and a generated set.
    _write(repo, "keep.txt", "base")
    _write(repo, "released.txt", "base")
    _write(repo, "generated/record.json", "v1")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "base")
    base_tree = _git(repo, "rev-parse", "HEAD^{tree}")

    # The previous proposal: overlaid released.txt, generated a file this run does
    # not generate, and somebody edited it by hand.
    _write(repo, "released.txt", "overlaid")
    _write(repo, "generated/record.json", "v2")
    _write(repo, "generated/old.txt", "old")
    _write(repo, "manual.txt", "hand edit")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-qm", "previous proposal")
    parent = _git(repo, "rev-parse", "HEAD")

    # This run's worktree: record v3, old.txt not produced, released.txt back to base.
    _write(repo, "generated/record.json", "v3")
    os.unlink(os.path.join(repo, "generated", "old.txt"))
    _write(repo, "released.txt", "base")
    _write(repo, "manual.txt", "hand edit")
    manifest = tmp_path / "generated.json"
    manifest.write_text(json.dumps({"files": [{"path": "generated/record.json"}]}),
                        encoding="utf-8")
    return repo, base_tree, parent, str(manifest)


def test_the_proposal_is_the_base_tree_plus_only_what_this_run_generated(tmp_path):
    repo, base_tree, parent, manifest = _fixture(tmp_path)
    commit = tree_rule.build(repo, base_tree, parent, manifest, "proposal")
    assert commit

    assert _read(repo, commit, "generated/record.json") == "v3"
    assert _read(repo, commit, "keep.txt") == "base", "a file the run never touches is untouched"
    assert _read(repo, commit, "released.txt") == "base", \
        "a base file that was overlaid and then released returns to its base content"
    assert _read(repo, commit, "generated/old.txt") is None, \
        "a file that used to be generated and is not now is gone"
    assert _read(repo, commit, "manual.txt") is None, \
        "a hand edit on the proposal branch does not survive the next run"


def test_the_deletions_are_named_in_the_diff_against_the_parent(tmp_path):
    repo, base_tree, parent, manifest = _fixture(tmp_path)
    commit = tree_rule.build(repo, base_tree, parent, manifest, "proposal")
    status = _git(repo, "diff", "--name-status", parent, commit)
    changes = dict(line.split("\t", 1)[::-1] for line in status.splitlines() if "\t" in line)
    assert changes["generated/old.txt"] == "D", "the deletion is explicit, not silent"
    assert changes["manual.txt"] == "D", "the hand edit shows as a deletion, not a quiet loss"
    assert changes["generated/record.json"] == "M"
    assert changes["released.txt"] == "M", "the revert is a change, not a disappearance"
    assert "keep.txt" not in changes


def test_a_tree_equal_to_the_parent_proposes_nothing(tmp_path):
    repo, base_tree, parent, manifest = _fixture(tmp_path)
    # The first proposal brings the branch up to date with the base rule...
    first = tree_rule.build(repo, base_tree, parent, manifest, "proposal")
    assert first
    # ...and the second run, with the same worktree and the same manifest, changes
    # nothing about that tree, so there is nothing to propose.
    assert tree_rule.build(repo, base_tree, first, manifest, "proposal") is None


def test_a_generated_set_missing_the_record_or_the_pack_is_incomplete():
    missing = generated.incomplete(["cases/proof-pack-sample/local-run/observation.json"])
    assert "cases/proof-pack-sample/out/proof-pack.json" in missing
    assert "cases/proof-pack-sample/out/proof-pack.md" in missing
    assert generated.incomplete(list(generated.REQUIRED)) == []
    assert generated.INCOMPLETE == 12


def test_the_manifest_carries_a_hash_and_a_size_for_each_file(tmp_path):
    repo = str(tmp_path / "repo")
    os.makedirs(os.path.join(repo, "cases"))
    with open(os.path.join(repo, "cases", "a.json"), "w", encoding="utf-8") as handle:
        handle.write("{}\n")
    manifest = generated.manifest_of(repo, ["cases/a.json"])
    assert manifest["files"][0]["path"] == "cases/a.json"
    assert len(manifest["files"][0]["sha256"]) == 64
    assert manifest["files"][0]["bytes"] == 3


def test_the_screens_are_still_a_path_the_run_may_not_write():
    """The guard from the previous change stays exactly where it was."""
    assert not generated.is_generated(
        "cases/proof-pack-sample/local-run/evidence/screens/declared-00-01-after-send.png")
