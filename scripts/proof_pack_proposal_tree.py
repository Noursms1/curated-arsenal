#!/usr/bin/env python3
"""Build the proposal commit: the base tree, plus only what this run generated.

The rule, and why it is not "the parent's tree plus additions":

  * the commit's parent is the previous proposal head, so the proposal's history is
    not rewritten;
  * the commit's tree is the base tree, pinned by SHA, with the manifest's files
    overlaid and nothing else.

Three consequences follow from that and none of them has to be remembered:

  1. a file that used to be generated and is not generated now is absent from the
     overlay, so the diff against the parent names its deletion;
  2. a file that exists in the base, was overlaid by an earlier run and is not
     overlaid now reverts to its base content rather than being deleted;
  3. a manual edit made on the proposal branch does not survive, because the
     branch's own tree is not its parent here.

A tree equal to the parent's means there is nothing to propose; that is exit 10 and
not a failure. Everything else prints the commit sha.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile

NOTHING = 10


def _git(repo, *args, index=None, check=True):
    env = dict(os.environ)
    if index:
        env["GIT_INDEX_FILE"] = index
    result = subprocess.run(["git", "-C", repo, *args], capture_output=True, text=True,
                            env=env, timeout=120)
    if check and result.returncode != 0:
        raise SystemExit("git %s failed: %s" % (" ".join(args), result.stderr.strip()[:400]))
    return result.stdout.strip()


def build(repo, base_tree, parent, manifest, message, index=None):
    """The proposal commit's sha, or None when the tree is already the parent's."""
    with open(manifest, "r", encoding="utf-8") as handle:
        files = [entry["path"] for entry in json.load(handle).get("files") or []]
    handle, index = tempfile.mkstemp(prefix="proposal-", suffix=".index")
    os.close(handle)
    try:
        _git(repo, "read-tree", base_tree, index=index)
        for path in files:
            _git(repo, "add", "--", path, index=index)
        tree = _git(repo, "write-tree", index=index)
        if tree == _git(repo, "rev-parse", "%s^{tree}" % parent):
            return None
        return _git(repo, "commit-tree", tree, "-p", parent, "-m", message)
    finally:
        try:
            os.unlink(index)
        except OSError:
            pass


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", default=os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    parser.add_argument("--base-tree", required=True, help="the tree the run was made on")
    parser.add_argument("--parent", required=True, help="the previous proposal head")
    parser.add_argument("--manifest", required=True, help="the generated set, with hashes")
    parser.add_argument("--message", required=True)
    args = parser.parse_args(argv)

    commit = build(args.repo, args.base_tree, args.parent, args.manifest, args.message)
    if commit is None:
        print("nothing to propose: the proposal branch already carries this tree")
        return NOTHING
    print(commit)
    return 0


if __name__ == "__main__":
    sys.exit(main())
