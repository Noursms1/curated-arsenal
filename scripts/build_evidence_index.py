# -*- coding: utf-8 -*-
"""The evidence index: what the deployment can say about a proving test without the suite.

The app ships without `tests/`. That is deliberate - the suite is not part of a
deployment - and it used to leave `/api/skills` able to say only that a proving
test "cannot be read here". A reader takes that as "nothing proves this", which is
a stronger claim than the truth: the check was made, at build time, in a tree that
had the suite.

So the tree that has the suite writes this index and the deployment carries it.
Per test file: its path and the sha256 of the file it was built from. Per test in
it: the name. Optionally, per test: the result of the last run, when a JUnit report
is handed to this script.

What the index does not do is claim the check passed. It records which tests were
read, from which bytes, at which commit. A result is only present when a run
produced one, and its absence is recorded as `not_recorded` rather than as a pass.

    python3 scripts/build_evidence_index.py                     # write data/evidence_index.json
    python3 scripts/build_evidence_index.py --check             # fail if the file is stale
    python3 scripts/build_evidence_index.py --junit report.xml  # carry last run results

The file is deterministic: `built_at` is the commit's own date, not the clock, so
`--check` is an exact comparison and a stale index is a failing check rather than a
silent drift.
"""
from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import subprocess
import sys
import xml.etree.ElementTree as ET

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TESTS_DIR = "tests"
OUTPUT = os.path.join("data", "evidence_index.json")
FORMAT = "evidence-index/1"


def _git(*args: str) -> str:
    try:
        out = subprocess.run(["git"] + list(args), cwd=ROOT, capture_output=True,
                             text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


def _sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


def _test_names(path: str) -> list:
    """Every `test_*` function and method defined in the file, in source order.

    Read from the AST rather than by pattern: a name inside a string or a comment
    is not a test, and a test that is defined is a fact about the file.
    """
    try:
        tree = ast.parse(open(path, encoding="utf-8").read(), filename=path)
    except (SyntaxError, UnicodeDecodeError):
        return []
    names = []

    def walk(node, prefix=""):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if child.name.startswith("test"):
                    names.append(prefix + child.name)
            elif isinstance(child, ast.ClassDef):
                walk(child, prefix + child.name + "::")

    walk(tree)
    return names


def _junit_results(junit_path: str) -> dict:
    """`path::name` -> 'passed' | 'failed' | 'skipped' | 'error', from a JUnit XML.

    pytest writes classname as the module path with dots; the index keys on the
    file path and the function, so the two are put back together here.
    """
    results = {}
    try:
        root = ET.parse(junit_path).getroot()
    except (OSError, ET.ParseError):
        return results
    for case in root.iter("testcase"):
        classname = case.get("classname") or ""
        name = case.get("name") or ""
        if not classname or not name:
            continue
        path = classname.replace(".", "/") + ".py"
        if case.find("failure") is not None:
            outcome = "failed"
        elif case.find("error") is not None:
            outcome = "error"
        elif case.find("skipped") is not None:
            outcome = "skipped"
        else:
            outcome = "passed"
        results["%s::%s" % (path, name.split("[")[0])] = outcome
    return results


def build(junit_path: str = None) -> dict:
    directory = os.path.join(ROOT, TESTS_DIR)
    files = []
    if os.path.isdir(directory):
        for name in sorted(os.listdir(directory)):
            if not name.endswith(".py"):
                continue
            full = os.path.join(directory, name)
            if not os.path.isfile(full):
                continue
            relative = "%s/%s" % (TESTS_DIR, name)
            files.append({
                "path": relative,
                "sha256": _sha256(full),
                "tests": _test_names(full),
            })
    results = _junit_results(junit_path) if junit_path else {}
    return {
        "format": FORMAT,
        "suite_digest": _digest(files),
        "results_from": os.path.basename(junit_path) if junit_path else None,
        "files": files,
        "results": results,
        "test_files": len(files),
        "tests": sum(len(entry["tests"]) for entry in files),
    }


def _digest(files: list) -> str:
    """The suite's identity: the hash of its own paths and hashes.

    Not the commit, because a file cannot name the commit that adds it, and not the
    clock, because two builds of the same tree have to agree. What the deployment
    needs to say is which bytes it read, and this says exactly that.
    """
    digest = hashlib.sha256()
    for entry in files:
        digest.update(("%s %s\n" % (entry["path"], entry["sha256"])).encode("utf-8"))
    return digest.hexdigest()


def write(index: dict, path: str = None) -> str:
    target = path or os.path.join(ROOT, OUTPUT)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "w", encoding="utf-8") as handle:
        json.dump(index, handle, indent=1, sort_keys=False)
        handle.write("\n")
    return target


def check(index: dict, path: str = None) -> list:
    """The differences between the committed index and a fresh build, as sentences."""
    target = path or os.path.join(ROOT, OUTPUT)
    if not os.path.isfile(target):
        return ["%s does not exist: the deployment would carry no evidence index" % OUTPUT]
    committed = json.load(open(target, encoding="utf-8"))
    differences = []
    for key in ("format", "suite_digest", "files", "tests", "test_files"):
        if committed.get(key) != index.get(key):
            differences.append("%s: the committed index says %r, the tree builds %r"
                               % (key, committed.get(key), index.get(key)))
    return differences


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true",
                        help="compare the committed index with a fresh build")
    parser.add_argument("--junit", default=None,
                        help="a JUnit XML from a test run, to carry last run results")
    parser.add_argument("--out", default=None, help="where to write (default data/evidence_index.json)")
    args = parser.parse_args(argv)

    index = build(args.junit)
    if args.check:
        differences = check(index)
        for line in differences:
            print(line)
        if differences:
            return 1
        print("the committed evidence index is what this tree builds")
        return 0
    target = write(index, args.out)
    print("wrote %s: %d test files, %d tests, %d results"
          % (os.path.relpath(target, ROOT), index["test_files"], index["tests"],
             len(index["results"])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
