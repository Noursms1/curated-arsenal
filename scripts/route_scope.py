#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Write the inventory of every place a tool is started, from the code itself.

    python scripts/route_scope.py --write
    python scripts/route_scope.py --check

Two questions are answered from `app.py`'s own syntax tree rather than from anyone's
memory of it:

  * where a registered tool is started, and whether that call passes the scope list
    the run is allowed to reach;
  * whether every start goes through the one function that checks the caller's
    operation set, so that a route added tomorrow inherits the check instead of
    having to remember it.

`docs/ROUTE-SCOPE.md` is written from that walk. The point is not the number: it is
that the number is recomputed, and that a test fails when a new start appears that
nobody classified.
"""
from __future__ import annotations

import argparse
import ast
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_FILE = os.path.join(BASE_DIR, "app.py")
DOC_FILE = os.path.join(BASE_DIR, "docs", "ROUTE-SCOPE.md")

BEGIN = "<!-- BEGIN generated: tool-start sites -->"
END = "<!-- END generated: tool-start sites -->"

DISPATCH = "_run_one"
RUNNER = "run_tool"


def _route_of(decorators):
    """The route a decorated function serves, as `METHOD path`, or None."""
    for decorator in decorators:
        if not isinstance(decorator, ast.Call):
            continue
        name = getattr(decorator.func, "attr", None) or getattr(decorator.func, "id", None)
        if name != "route":
            continue
        path = ""
        if decorator.args and isinstance(decorator.args[0], ast.Constant):
            path = str(decorator.args[0].value)
        methods = ["GET"]
        for keyword in decorator.keywords:
            if keyword.arg == "methods" and isinstance(keyword.value, (ast.List, ast.Tuple)):
                methods = [str(element.value) for element in keyword.value.elts
                           if isinstance(element, ast.Constant)]
        return "%s %s" % ("/".join(methods), path)
    return None


def _passes_scope(call):
    """Whether this call hands the run a list of hosts it may reach."""
    for keyword in call.keywords:
        if keyword.arg == "scope_hosts":
            return True
        if keyword.arg and "scope" in keyword.arg:
            return True
    for argument in call.args:
        if isinstance(argument, ast.Name) and "scope" in argument.id:
            return True
    return False


def _covered(site):
    """How this site's operation-set check happens, or `no`.

    A site that calls `_run_one` is covered by that function, which refuses before it
    starts anything. A site that calls the runner directly is covered only when its own
    function consults the set first - which is what the recon chain does, because its
    child starts the tools and a refusal after the child is running is too late.
    """
    if site["kind"] == "dispatch":
        return "by `%s`" % DISPATCH
    return "in this function" if site["checks_ops"] else "no"


def _checks_ops(function_node):
    """Whether this function consults the caller's operation set before it starts a tool."""
    if function_node is None:
        return False
    for node in ast.walk(function_node):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
        if name in ("_require_operation", "tools_for", "denial", "_idempotent_sentence"):
            return True
    return False


def collect(path=APP_FILE):
    """Every tool-start site in app.py, with the route it lives on."""
    with open(path, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())

    sites = []
    stack = []

    class Walker(ast.NodeVisitor):
        def visit_FunctionDef(self, node):
            stack.append(node)
            self.generic_visit(node)
            stack.pop()

        visit_AsyncFunctionDef = visit_FunctionDef

        def visit_Call(self, node):
            name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
            kind = None
            if name == DISPATCH:
                kind = "dispatch"
            elif name == RUNNER:
                kind = "runner"
            if kind:
                enclosing = stack[-1] if stack else None
                sites.append({
                    "kind": kind,
                    "line": node.lineno,
                    "function": enclosing.name if enclosing else "<module>",
                    "route": _route_of(enclosing.decorator_list) if enclosing else None,
                    "passes_scope": _passes_scope(node),
                    "checks_ops": _checks_ops(enclosing),
                })
            self.generic_visit(node)

    Walker().visit(tree)
    sites.sort(key=lambda site: site["line"])
    return sites


def summary(sites):
    dispatch = [site for site in sites if site["kind"] == "dispatch"]
    runners = [site for site in sites if site["kind"] == "runner"]
    with_scope = [site for site in dispatch if site["passes_scope"]]
    return {
        "dispatch_sites": len(dispatch),
        "runner_sites": len(runners),
        "with_scope": len(with_scope),
        "without_scope": len(dispatch) - len(with_scope),
        "routed": len([site for site in dispatch if site["route"]]),
        "without_ops_check": [site for site in sites if _covered(site) == "no"],
        "runner_functions": sorted({site["function"] for site in runners}),
    }


def render(sites):
    counts = summary(sites)
    lines = [BEGIN, ""]
    lines.append("## Every place a tool is started")
    lines.append("")
    lines.append("| line | function | route | kind | passes a scope list | checks the operation set |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for site in sites:
        lines.append("| `app.py:%d` | `%s` | %s | %s | %s | %s |" % (
            site["line"], site["function"], ("`%s`" % site["route"]) if site["route"] else "not a route",
            "starts the tool" if site["kind"] == "dispatch" else "the runner itself",
            "yes" if site["passes_scope"] else "**no**",
            _covered(site) if _covered(site) != "no" else "**no**"))
    lines.append("")
    lines.append("## The counts, from that table")
    lines.append("")
    lines.append("- %d place(s) call `%s`, the function that checks the caller's operation set "
                 "and then starts the tool." % (counts["dispatch_sites"], DISPATCH))
    lines.append("- %d of those pass a scope list for the run to reach, and %d do not." % (
        counts["with_scope"], counts["without_scope"]))
    lines.append("- %d of the %d are on a route; the rest are reached from one." % (
        counts["routed"], counts["dispatch_sites"]))
    lines.append("- `runner.run_tool` is called from %d place(s): %s. `%s` refuses before it "
                 "starts anything when the caller's operation set does not name the tool; the "
                 "chain's own call starts tools inside its child, so it filters the list it "
                 "hands over instead." % (
                     counts["runner_sites"],
                     ", ".join("`%s`" % name for name in counts["runner_functions"]) or "none",
                     DISPATCH))
    if counts["without_ops_check"]:
        lines.append("- **%d site(s) start a tool without consulting the operation set: %s.**" % (
            len(counts["without_ops_check"]),
            ", ".join("`app.py:%d` in `%s`" % (site["line"], site["function"])
                      for site in counts["without_ops_check"])))
    else:
        lines.append("- Every site that starts a tool is covered by the operation-set check, "
                 "either because it goes through `%s` or because its own function filters the "
                 "list the child is given." % DISPATCH)
    lines.append("")
    lines.append("A start that passes no scope list is not a defect on its own: an offline "
                 "tool reads a file and reaches no host. It is a fact this table states so "
                 "that the next reader does not have to guess which of the two a line is.")
    lines.append("")
    lines.append(END)
    return "\n".join(lines) + "\n"


def write(sites):
    block = render(sites)
    try:
        with open(DOC_FILE, encoding="utf-8") as handle:
            text = handle.read()
    except OSError:
        text = "# Where a tool is started\n\n"
    if BEGIN in text and END in text:
        text = text.split(BEGIN)[0] + block + text.split(END, 1)[1]
    else:
        text = text.rstrip() + "\n\n" + block
    with open(DOC_FILE, "w", encoding="utf-8") as handle:
        handle.write(text)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)
    sites = collect()
    if args.write:
        write(sites)
        counts = summary(sites)
        print("wrote %s: %d dispatch site(s), %d with scope, %d without, %d runner call(s)" % (
            os.path.relpath(DOC_FILE, BASE_DIR), counts["dispatch_sites"], counts["with_scope"],
            counts["without_scope"], counts["runner_sites"]))
        return 0
    if args.check:
        try:
            with open(DOC_FILE, encoding="utf-8") as handle:
                text = handle.read()
        except OSError:
            text = ""
        if render(sites).strip() not in text:
            print("out of date: docs/ROUTE-SCOPE.md")
            print("run: python scripts/route_scope.py --write")
            return 1
        print("the inventory is current: %d dispatch site(s)" % summary(sites)["dispatch_sites"])
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
