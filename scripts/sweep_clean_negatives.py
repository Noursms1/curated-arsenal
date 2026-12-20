#!/usr/bin/env python3
"""Find the shape that produced every silent defect tonight.

A function that answers the same way when it found nothing and when the call
failed. The caller cannot tell the two apart, so a failure is reported as a clean
result. This is a read-only sweep: it prints what it finds, it changes nothing.

Shapes it reports, per function:
  empty-on-error    an `except` whose whole body is `return []`, `{}`, `""`, `0`,
                    `None` or `pass`, in a function that also returns a real value
  swallow           a bare `except: pass` or `except Exception: pass` anywhere
  same-value        a function that returns the identical literal on two or more
                    distinct paths, one of them an error path

Usage: python3 scripts/sweep_clean_negatives.py [--json]
"""
import argparse
import ast
import json
import os
import sys

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                       "data", "scripts")
EMPTY_LITERALS = ([], {}, "", 0, None)


def _is_empty(node):
    if node is None:
        return True
    if isinstance(node, ast.Pass):
        return True
    if isinstance(node, ast.Constant):
        return node.value in ("", 0, None, False)
    if isinstance(node, ast.List) and not node.elts:
        return True
    if isinstance(node, ast.Dict) and not node.keys:
        return True
    return False


def _returns(node):
    for child in ast.walk(node):
        if isinstance(child, ast.Return):
            yield child


def sweep_function(fn):
    hits = []
    handlers = [n for n in ast.walk(fn) if isinstance(n, ast.ExceptHandler)]
    for handler in handlers:
        body = [stmt for stmt in handler.body if not isinstance(stmt, ast.Pass)]
        if not body:
            hits.append({"kind": "swallow", "line": handler.lineno,
                         "detail": "except with only pass"})
            continue
        if len(body) == 1 and isinstance(body[0], ast.Return) and _is_empty(body[0].value):
            hits.append({"kind": "empty-on-error", "line": handler.lineno,
                         "detail": "except returns an empty value, so failure reads as "
                                   "'nothing found'"})
    # The same literal returned on an error path and on a normal path.
    values = {}
    for ret in _returns(fn):
        if _is_empty(ret.value):
            values.setdefault("empty", []).append(ret.lineno)
    if len(values.get("empty") or []) >= 2:
        error_lines = {h["line"] for h in hits}
        if any(True for line in values["empty"]
               if any(abs(line - err) <= 3 for err in error_lines)):
            hits.append({"kind": "same-value", "line": min(values["empty"]),
                         "detail": "an empty value is returned on both the error path and "
                                   "another path"})
    return hits


def sweep_file(path):
    try:
        tree = ast.parse(open(path, "r", encoding="utf-8").read())
    except (OSError, SyntaxError) as exc:
        return [{"file": os.path.basename(path), "function": "<file>", "kind": "unreadable",
                 "line": 0, "detail": str(exc)}]
    out = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            for hit in sweep_function(node):
                hit.update({"file": os.path.basename(path), "function": node.name})
                out.append(hit)
    return out


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()

    findings = []
    for name in sorted(os.listdir(SCRIPTS)):
        if name.endswith(".py") and not name.startswith("_"):
            findings += sweep_file(os.path.join(SCRIPTS, name))

    if args.json:
        print(json.dumps({"count": len(findings), "findings": findings}, indent=2))
        return 0

    by_kind = {}
    for hit in findings:
        by_kind.setdefault(hit["kind"], []).append(hit)
    files = sorted({hit["file"] for hit in findings})
    print("%d hit(s) in %d tool script(s), %d kind(s)" % (len(findings), len(files), len(by_kind)))
    print("A hit is a shape to read, not a defect: an empty value is the right answer for "
          "some of these (a signature that did not verify returns False, correctly).")
    for kind, hits in sorted(by_kind.items()):
        print("\n## %s (%d)" % (kind, len(hits)))
        for hit in hits:
            print("  %s:%s %s - %s" % (hit["file"], hit["line"], hit["function"], hit["detail"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
