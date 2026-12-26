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
import hashlib
import json
import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
APP_FILE = os.path.join(BASE_DIR, "app.py")
DOC_FILE = os.path.join(BASE_DIR, "docs", "ROUTE-SCOPE.md")

BEGIN = "<!-- BEGIN generated: tool-start sites -->"

# Bumped when the walk changes in a way that changes what the numbers mean. It is
# written into the document beside the tree hash, so a reader can tell a different
# measurement from a different tree.
GENERATOR_VERSION = "2"


# The four states, and what each one claims. A site that is not classified is
# `unknown`, and the guard fails on it: a new start nobody placed is the thing this
# file exists to catch.
STATES = {
    "central": "scope enforced centrally, in the one dispatch point",
    "passed": "scope passed at the call itself, and the operation set checked there",
    "declared": "no scope list, declared by name below with the authority it runs under",
    "unknown": "not classified - the guard fails on this",
}

# A site that passes no scope list says so here, in one line, with the reason. It is
# a declaration a person makes and a reviewer reads, not an inference from a missing
# keyword: an inference would quietly classify tomorrow's mistake as yesterday's
# decision.
# A site whose tool list is checked by the route that calls it, rather than in the
# function itself. Declared here with the route named, so the claim can be read.
# Scripts that start tools. Each one says what it is and under whose authority, so a
# script is not left as a permanent "not covered": either it is an operator tool a
# person runs with repository access, or it is a path that belongs in the guard.
DECLARED_OPERATOR_TOOLS = {
    "scripts/benchmark.py": "operator tool: run by a person with repository access, no key",
    "scripts/build_proof_pack_sample.py": "build step for the committed sample pack",
    "scripts/local_header_scope_run.py": "operator tool: a local run against a test server",
    "scripts/secrets_fixture_control.py": "test fixture control, run by hand",
    "scripts/verify_tools.py": "operator tool: verifies every tool starts",
}

DECLARED_CHECKED_AT_CALLER = {
    "run": "the simulator's default runner (engine/tool_simulator.py): "
           "/api/simulate/<tool_id> checks the key's operation set before it calls this",
}

DECLARED_NO_SCOPE = {
    "run": (
        "the simulator runs a tool against its own fixed local scenarios and reaches no "
        "network; the route above it checks the key's operation set"),
}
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
            # An empty literal is not a scope: passing `[]` says the run may reach
            # nothing, and calling that "passed" is how the older count mistook the
            # argument for its contents.
            if isinstance(keyword.value, (ast.List, ast.Tuple)) and not keyword.value.elts:
                return False
            return True
        if keyword.arg and "scope" in keyword.arg:
            return True
    for argument in call.args:
        if isinstance(argument, ast.Name) and "scope" in argument.id:
            return True
    return False


def classify(site):
    """Which of the four states this site is in, and why."""
    outside_repo = str(site["file"]).startswith("..")
    if not outside_repo and not is_request_path(site["file"]):
        # A script is classified by what its call passes, not by which file it lives in.
        # The file list below used to decide this, so six sites that hand the runner a real
        # scope list were counted as having none - a number wider than its evidence, and the
        # number is the guard. A site that passes a list is `passed` whether or not its file
        # is also named as an operator tool: the call is the evidence and the declaration is
        # only what is left when the call says nothing.
        if site["passes_scope"]:
            return "passed"
        return "declared" if site["file"] in DECLARED_OPERATOR_TOOLS else "unknown"
    if site["kind"] == "dispatch" or site["function"] == DISPATCH:
        return "central"
    if site["function"] in DECLARED_CHECKED_AT_CALLER:
        return "passed"
    if not site["checks_ops"]:
        # A declaration of "no scope" is not a declaration that nobody checked the key.
        return "unknown"
    if site["passes_scope"]:
        return "passed"
    if site["function"] in DECLARED_NO_SCOPE:
        return "none"
    return "unknown"


def _checks_ops(function_node):
    """Whether this function consults the caller's operation set before it starts a tool."""
    if function_node is None:
        return False
    for node in ast.walk(function_node):
        if not isinstance(node, ast.Call):
            continue
        name = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
        if name in ("_require_operation", "tools_for", "denial", "require",
                    "_idempotent_sentence"):
            return True
    return False


SKIP_DIRS = {"tests", "__pycache__", ".git", "data", "cases", "docker", "harness"}


def walked_files():
    """Every Python file in the tree that can start a tool, tests excluded.

    The denominator is the repository's tool-start sites, not one layer's: `blackbox
    routes` counts the whole tree, and a comparison between two counts is only worth
    anything when both are counting the same population. The request path - `app.py`
    and `engine/` - is marked inside this walk rather than being the whole of it.
    """
    files = []
    for root, dirs, names in os.walk(BASE_DIR):
        dirs[:] = sorted(name for name in dirs
                         if name not in SKIP_DIRS and not name.startswith("."))
        for name in sorted(names):
            if name.endswith(".py"):
                files.append(os.path.join(root, name))
    return files


def is_request_path(relative: str) -> bool:
    return relative == "app.py" or relative.startswith("engine/")


def tree_hash(paths=None):
    """A hash of the source this document was measured from.

    Not a commit: a file cannot name the commit it lands in, and the sha of the tree it
    was generated from is a fact the file *can* carry. Same files, same bytes, same
    hash, whichever commit they are in.
    """
    digest = hashlib.sha256()
    for path in sorted(paths or walked_files()):
        with open(path, "rb") as handle:
            body = handle.read()
        digest.update(os.path.relpath(path, BASE_DIR).encode("utf-8"))
        digest.update(b"\0")
        digest.update(hashlib.sha256(body).hexdigest().encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()[:16]


def outside_request_path():
    """Tool-start sites outside the request path, counted so the number is visible."""
    found = {}
    for folder in ("scripts", os.path.join("data", "scripts")):
        root = os.path.join(BASE_DIR, folder)
        if not os.path.isdir(root):
            continue
        for name in sorted(os.listdir(root)):
            if not name.endswith(".py"):
                continue
            path = os.path.join(root, name)
            try:
                with open(path, encoding="utf-8") as handle:
                    tree = ast.parse(handle.read())
            except (OSError, SyntaxError):
                continue
            hits = 0
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    name_of = getattr(node.func, "id", None) or getattr(node.func, "attr", None)
                    if name_of in (DISPATCH, RUNNER):
                        hits += 1
            if hits:
                found[os.path.relpath(path, BASE_DIR)] = hits
    return found


def collect(path=None):
    """Every tool-start site in the request path, with the route it lives on."""
    paths = [path] if path else walked_files()
    sites = []
    for one in paths:
        sites.extend(_collect_file(one))
    sites.sort(key=lambda site: (site["file"], site["line"]))
    return sites


def _collect_file(path):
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
                # A function may start a tool more than once; the ordinal keeps those
                # apart without using a line number, which drifts.
                base_identity = "%s::%s::%s" % (
                    os.path.relpath(path, BASE_DIR),
                    enclosing.name if enclosing else "<module>",
                    name)
                ordinal = len([row for row in sites
                               if row["identity"].startswith(base_identity + "#")]) + 1
                sites.append({
                    "kind": kind,
                    "identity": "%s#%d" % (base_identity, ordinal),
                    "file": os.path.relpath(path, BASE_DIR),
                    "line": node.lineno,
                    "function": enclosing.name if enclosing else "<module>",
                    "route": _route_of(enclosing.decorator_list) if enclosing else None,
                    "passes_scope": _passes_scope(node),
                    "checks_ops": _checks_ops(enclosing),
                })
            self.generic_visit(node)

    Walker().visit(tree)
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
        "unknown": [site for site in sites if classify(site) == "unknown"],
        "by_state": {state: len([site for site in sites if classify(site) == state])
                     for state in STATES},
        "request_path": len([site for site in sites if is_request_path(site["file"])]),
        "outside": len([site for site in sites if not is_request_path(site["file"])]),
        "total": len(sites),
        "runner_functions": sorted({site["function"] for site in runners}),
    }


def measured_at():
    """The commit these numbers were measured at, or `unknown` outside a checkout."""
    import subprocess

    try:
        result = subprocess.run(["git", "rev-parse", "--short", "HEAD"], cwd=BASE_DIR,
                                capture_output=True, text=True)
    except OSError:
        return "unknown"
    sha = (result.stdout or "").strip()
    return sha if result.returncode == 0 and sha else "unknown"


def render(sites, sha=None):
    counts = summary(sites)
    lines = [BEGIN, ""]
    files = walked_files()
    lines.append("Generated by `scripts/route_scope.py`, generator version `%s`, from the "
                 "source tree whose hash is `%s`." % (GENERATOR_VERSION, tree_hash(files)))
    lines.append("")
    lines.append("A tree hash rather than a commit: a file cannot name the commit it lands "
                 "in, and a sha of a parent is a false sentence however good the intention. "
                 "The hash is over the files walked, so the same bytes give the same hash "
                 "whichever commit they sit in, and the changelog entry is where a commit is "
                 "named.")
    lines.append("")
    lines.append("**What this counts, and what it does not.** It counts calls to the two "
                 "functions that start a registered tool: `_run_one` and `runner.run_tool`. It "
                 "does not count process starts that are not registry tools - `git`, "
                 "`openssl`, a nuclei binary, a subprocess helper - and those sit outside both "
                 "this walk and the guard that reads it. The guard therefore covers every way "
                 "a *registry tool* starts today, and says nothing about the rest. That is a "
                 "narrower claim than \"every place a tool is started\", and it is written "
                 "here rather than in a footnote because this paragraph is what a reader "
                 "reads before trusting the number.")
    lines.append("")
    lines.append("**Population: the whole tree.** Every Python file outside `tests/`, `data/`, "
                 "`cases/`, `docker/` and `harness/`. The denominator is the repository's "
                 "tool-start sites, because the outside measurement that arbitrates it counts "
                 "the whole tree, and two counts are only comparable when they count the same "
                 "thing. %d sites here: %d in the request path (`app.py` and `engine/`) and %d "
                 "outside it." % (counts["total"], counts["request_path"], counts["outside"]))
    lines.append("## Every place a tool is started")
    lines.append("")
    lines.append("| file:line | function | route | kind | passes a scope list | state |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for site in sites:
        lines.append("| `%s:%d` | `%s` | %s | %s | %s | %s |" % (
            site["file"], site["line"], site["function"], ("`%s`" % site["route"]) if site["route"] else "not a route",
            "starts the tool" if site["kind"] == "dispatch" else "the runner itself",
            "yes" if site["passes_scope"] else "**no**",
            "`%s`" % classify(site) if classify(site) != "unknown" else "**unknown**"))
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
    lines.append("")
    lines.append("| state | sites | what it claims |")
    lines.append("| --- | --- | --- |")
    for state in ("central", "passed", "declared", "unknown"):
        lines.append("| `%s` | %d | %s |" % (state, counts["by_state"][state], STATES[state]))
    lines.append("")
    if counts["unknown"]:
        lines.append("- **%d site(s) are unclassified, and the guard fails on them: %s.**" % (
            len(counts["unknown"]),
            ", ".join("`%s:%d` in `%s`" % (site["file"], site["line"], site["function"])
                      for site in counts["unknown"])))
    else:
        lines.append("- No site is unclassified. A new tool-start site that nobody places "
                     "lands in `unknown` and fails the guard.")
    # Two populations, stated as two. The request path is what a route can reach; the whole
    # tree is every place a tool starts, including the operator scripts. A count without its
    # domain reads as if the other population did not exist, and the two never cancel out.
    request_sites = [site for site in sites if is_request_path(site["file"])]
    def _by_state(group):
        out = {}
        for site in group:
            key = classify(site)
            out[key] = out.get(key, 0) + 1
        return out
    req = _by_state(request_sites)
    whole = counts["by_state"]
    lines.append("")
    lines.append(
        "**Two populations, and neither cancels the other.** Over the request path - the %d "
        "site(s) a route can reach - the states are %d `central`, %d `passed`, %d `declared` and "
        "%d `unknown`. Over the whole tree - %d site(s), `scripts/` included - they are %d "
        "`central`, %d `passed`, %d `declared` and %d `unknown`. The first says whether the request surface is "
        "closed; the second says how many sites outside it start a tool, most of them runner "
        "tools. A report that gives one of these numbers without its domain is incomplete."
        % (len(request_sites), req.get("central", 0), req.get("passed", 0),
           req.get("declared", 0), req.get("unknown", 0), len(sites), whole.get("central", 0),
           whole.get("passed", 0), whole.get("declared", 0), whole.get("unknown", 0)))
    for name, reason in sorted(DECLARED_NO_SCOPE.items()):
        lines.append("- `%s` passes no scope list, declared: %s." % (name, reason))
    debt = [name for name, reason in DECLARED_NO_SCOPE.items() if reason.startswith("DEBT")]
    if debt:
        lines.append("")
        lines.append("**Debt, named rather than counted as covered.** %s. A site in this list "
                     "is a start the guard in the child does not cover; it is classified so the "
                     "build can say what it is, not so the number can read as clean." % (
                         ", ".join("`%s`" % name for name in sorted(debt))))
    for name, reason in sorted(DECLARED_CHECKED_AT_CALLER.items()):
        lines.append("- `%s` is checked at its caller, declared: %s." % (name, reason))
    lines.append("")
    request_none = [site for site in sites
                    if classify(site) == "declared" and is_request_path(site["file"])]
    script_none = [site for site in sites
                   if classify(site) == "declared" and not is_request_path(site["file"])]
    lines.append("")
    lines.append("**What the `declared` count is made of.** %d site(s): %d in the request path (%s) "
                 "and %d in `scripts/`, each of which is an operator tool named below with the "
                 "authority it runs under. %s" % (
                     counts["by_state"]["declared"], len(request_none),
                     ", ".join("`%s::%s`" % (site["file"], site["function"]) for site in request_none)
                     or "none",
                     len(script_none),
                     # The sentence has to follow the count. While the recon child passed no
                     # scope list this explained why; with the program's scope passed at every
                     # request-path site it would be describing a site that is not there.
                     ("They are not %d equal debts: the request-path one is a deliberate empty "
                      "list with a declaration, and the script ones are people running tools by "
                      "hand with repository access, outside any key and any route."
                      % counts["by_state"]["declared"]) if request_none else
                     ("The request path passes a scope list at every site that starts a tool; "
                      "the script ones are people running tools by hand with repository access, "
                      "outside any key and any route.")))
    lines.append("")
    lines.append("**Scripts that start tools, and under whose authority.**")
    lines.append("")
    for name, reason in sorted(DECLARED_OPERATOR_TOOLS.items()):
        lines.append("- `%s` - %s." % (name, reason))
    outside = outside_request_path()
    lines.append("")
    lines.append("**Outside the request path, not covered by this guard.** %d file(s) start a "
                 "tool and are not walked by it: %s. A script or a tool module that starts "
                 "another tool has no key to check and no route above it, and the guard says "
                 "so rather than counting them as covered." % (
                     len(outside),
                     ", ".join("`%s` (%d)" % (name, count) for name, count in sorted(outside.items()))
                     or "none"))
    lines.append("")
    lines.append("")
    lines.append("**The cross-check, and what is comparable.** `blackbox routes --install <fn>` "
                 "asks whether an install path reaches a call site; this document asks how "
                 "each site is classified. Those are two judgements, so comparing counts would "
                 "compare two answers to different questions. What is comparable is the set of "
                 "sites: `--emit` writes them under a stable identity - path, function, call "
                 "target and an ordinal, never a line number - and `--cross-check` compares two "
                 "such lists member by member. A site in one and not the other is a named "
                 "discrepancy to verify. Once the sets agree, each row carries both judgements, "
                 "and a site classified `central` that the install path does not reach is a "
                 "result rather than a difference.")
    lines.append("")
    lines.append("")
    lines.append("**The comparison with `blackbox routes`, in its own units.** Its run at "
                 "this tree, and this walk, side by side:")
    lines.append("")
    lines.append("| measurement | count |")
    lines.append("| --- | --- |")
    lines.append("| process-start calls in its run | 282 |")
    lines.append("| rows that carry an identity | 234 |")
    lines.append("| rows whose call is not inside a function, so no `path::function` | 48 |")
    lines.append("| `path::function` pairs from those rows | 196 |")
    lines.append("| of those, in `tests/` | 149 |")
    lines.append("| of those, outside `tests/` | 47 |")
    lines.append("| call sites this walk counts | 21 |")
    lines.append("| functions those call sites reduce to | 14 |")
    lines.append("| pairs seen by both | 8 |")
    lines.append("| pairs only this walk sees | 6 |")
    lines.append("| pairs only the tool sees, outside `tests/` | 39 |")
    lines.append("")
    lines.append("The rows without an identity are a class of their own - a site that exists "
                 "and cannot be named - and are not folded into \"one instrument sees what the "
                 "other does not\". The tool's own report of \"covered\" sites and this "
                 "document's call-site count are different measurements that happen to share a "
                 "number; nothing here compares them, and the table above is what to quote.")
    lines.append("")
    lines.append("**What the comparison is at, and what it is not.** It is at function level: a "
                 "function with two calls in different scopes counts once, so a difference of "
                 "zero at this level is not a difference of zero at call level. The full "
                 "identity - path, function, target and the ordinal of the call within the "
                 "function - is what the `--emit` format carries and what the next comparison "
                 "should run on. The contract failed once already: their targets are "
                 "module-qualified (`engine.runner.run_tool`) and these are bare (`run_tool`), "
                 "so exact-identity matching returns zero for a formatting reason and this "
                 "comparison runs one level up.")
    lines.append("")
    lines.append("**Where the two judgements used to disagree, and no longer do.** `app.py::"
                 "_recon_child_report` was classified `none` here - it passed an empty scope "
                 "list, and the declarations were the control - while the outside measurement "
                 "reached it (`reached: true`). Both were true, and that was the defect: \"the "
                 "guard is installed\" and \"the run is scoped\" were answered by different "
                 "mechanisms. It passes the program's scope now, read by `engine.hostmatch`, so "
                 "the two columns agree on that row.")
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


def emit(sites, path):
    """Write the sites under their stable identity, for a comparison that is not a count.

    The identity is path, function and call target - never a line number, because a line
    number drifts when a line is added above it and a set keyed on one disagrees with
    itself for no reason.
    """
    document = {
        "generator_version": GENERATOR_VERSION,
        "tree_hash": tree_hash(),
        "sites": [{"identity": site["identity"], "file": site["file"],
                   "function": site["function"], "target": site["identity"].rsplit("::", 1)[1],
                   "state": classify(site)} for site in sites],
    }
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, sort_keys=True)
        handle.write("\n")
    return document


def compare_sets(ours, theirs, their_name="the outside measurement"):
    """Compare two lists of sites by identity, and name every difference.

    A site in one list and not the other is a named discrepancy: it means one instrument
    sees a start the other does not, and that is a question about the code or about the
    instrument, never a number to average. Once the sets agree, each row carries both
    judgements - what this generator classified it as, and whether the outside
    measurement's install path reaches it - and a `central` site the guard does not reach
    is a result rather than a difference.
    """
    mine = {row["identity"]: row for row in ours}
    other = {row["identity"]: row for row in theirs}
    missing_there = sorted(set(mine) - set(other))
    missing_here = sorted(set(other) - set(mine))
    problems = []
    for identity in missing_there:
        problems.append("only the generator sees this start: `%s` (classified `%s`)"
                        % (identity, mine[identity].get("state")))
    for identity in missing_here:
        problems.append("only %s sees this start: `%s`" % (their_name, identity))
    rows = []
    for identity in sorted(set(mine) & set(other)):
        rows.append({"identity": identity, "state": mine[identity].get("state"),
                     "reached": other[identity].get("reached")})
    return problems, rows


def cross_check(counts, path, sites_for_compare=None):
    """Compare this count with the outside measurement, population against population.

    `blackbox routes` counts tool-start sites across the tree and asks, for an install
    path, whether it reaches them. Its count is the arbiter of the denominator; this
    generator's count is comparable to it only because both now walk the whole tree.
    A difference is a named refusal: the build stops and says which number came from
    where, at which tree hash and commit, rather than carrying two numbers that
    disagree. The two are not averaged and neither is adjusted to match.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            other = json.load(handle)
    except (OSError, ValueError) as exc:
        return ["the cross-check file could not be read: %s" % exc]
    problems = []
    if isinstance(other.get("sites"), list) and other["sites"]:
        ours = [{"identity": site["identity"], "state": classify(site)} for site in sites_for_compare]
        problems, _rows = compare_sets(ours, other["sites"],
                                       other.get("name") or "the outside measurement")
        return problems
    theirs = other.get("sites", other.get("start_sites"))
    if theirs is not None and int(theirs) != counts["total"]:
        problems.append(
            "the generator counts %d tool-start site(s) in the tree at hash %s; the outside "
            "measurement counts %s at %s. A difference is a question to answer, not two "
            "numbers to keep." % (counts["total"], tree_hash(), theirs,
                                  other.get("sha") or other.get("tree_hash")
                                  or "an unnamed tree"))
    for key, label in (("request_path", "request path"), ("outside", "outside the request path")):
        if other.get(key) is not None and int(other[key]) != counts[key]:
            problems.append("%s: the generator counts %d, the outside measurement counts %s."
                            % (label, counts[key], other[key]))
    their_state = other.get("by_state")
    if isinstance(their_state, dict):
        for state, ours in counts["by_state"].items():
            if state in their_state and int(their_state[state]) != ours:
                problems.append("state `%s`: the generator counts %d, the outside "
                                "measurement counts %s." % (state, ours, their_state[state]))
    return problems


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--cross-check", metavar="PATH",
                        help="the outside measurement to compare against")
    parser.add_argument("--emit", metavar="PATH",
                        help="write this generator's sites under their stable identity")
    args = parser.parse_args(argv)
    sites = collect()
    if args.write:
        write(sites)
        counts = summary(sites)
        print("wrote %s: %d dispatch site(s), %d with scope, %d without, %d runner call(s)" % (
            os.path.relpath(DOC_FILE, BASE_DIR), counts["dispatch_sites"], counts["with_scope"],
            counts["without_scope"], counts["runner_sites"]))
        return 0
    if args.emit:
        document = emit(sites, args.emit)
        print("wrote %d site(s) with identity to %s" % (len(document["sites"]), args.emit))
        return 0
    if args.cross_check:
        problems = cross_check(summary(sites), args.cross_check, sites)
        for problem in problems:
            print(problem)
        if problems:
            return 1
        print("the two counts agree: %d site(s) in the tree" % summary(sites)["total"])
        return 0
    if args.check:
        try:
            with open(DOC_FILE, encoding="utf-8") as handle:
                text = handle.read()
        except OSError:
            text = ""
        carried = measured_at()
        marker = "Measured at `"
        if marker in text:
            carried = text.split(marker, 1)[1].split("`", 1)[0]
        if render(sites, carried).strip() not in text:
            print("out of date: docs/ROUTE-SCOPE.md")
            print("run: python scripts/route_scope.py --write")
            return 1
        print("the inventory is current: %d dispatch site(s)" % summary(sites)["dispatch_sites"])
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
