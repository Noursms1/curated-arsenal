#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""The read-only map: what the tree's own syntax says about its links, with a denominator.

    python3 scripts/impact_map.py                        a summary, and the denominator
    python3 scripts/impact_map.py --json                 the whole map
    python3 scripts/impact_map.py --changed engine/inventory.py

This is layer 1 and nothing else. It reads the tree with `ast` and reports what it found; it
does not judge, does not fail a build, and writes nothing. The gate that recomputes a closure
and compares it with a manifest is a later step, and it can only be as good as this walk.

WHAT IT ENUMERATES, and why each one is here rather than in a hand-written document:

  import           who imports what, so a changed module has dependents at all
  route            every @app.route and the handler it decorates - a route nobody
                   classified is the first invariant the owner named
  env_read         every os.environ/os.getenv read: a deployment value with an owner
  job_field_write  every key of a job dict that is handed to a child through stdin
  job_field_read   every job.get/job[...] in the module that receives one
  child_process    every run_tool(module=...) - a link no import graph carries, which is
                   the deployment_handle shape exactly
  file_write       every write into the tree: a generated document and its source
  generated_doc    every script constant that names a document under docs/

WHAT IT DOES NOT SEE, declared rather than omitted (each lands in `unknowns` with a reason):

  a key built at run time, `getattr`, a route path that is not a string constant, a
  `module=` whose value is not a name or a constant, and anything in the directories the
  scope decision below excludes.

THE DENOMINATOR is the point of the file. Every count is stated as registered over total:

    registered    an occurrence the boundary registry (`data/boundaries.json`) names
    unregistered  an occurrence it does not - today, all of them, because no registry exists
    unknown       a construct the walk could not resolve, with its reason

Zero registered is not zero occurrences, and an empty registry is not an empty tree. A map
that printed only what it could resolve would read as a complete one.
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from engine import boundaries as boundaries_module  # noqa: E402 - after the path is set

REGISTRY_PATH = os.path.join("data", "boundaries.json")

# The directories the walk reads. `data/scripts` is the tool payload - one file per tool,
# imported by nothing in the app - and reading it would multiply every count by the size of
# the catalogue without adding a link the app walks. It is declared here rather than skipped
# silently, and the count of files left out is printed with the rest.
SCANNED = ("app.py", "engine", "scripts", "tests")
EXCLUDED_DIRS = {
    "data/scripts": "the tool payload: one file per tool, imported by no module the app runs",
    "static": "no Python",
    "templates": "no Python",
    "docs": "documents, and their links are generated_doc occurrences elsewhere",
    "cases": "recorded case data",
    "config": "configuration data",
    "harness": "test harness kept outside the app's import graph",
    "hunt-scripts": "one-off hunt scripts, not imported by the app",
    "skills": "agent skills",
    "docker": "images and entrypoints",
}

KINDS = ("import", "route", "env_read", "env_write", "job_field_write", "job_field_read",
         "child_process", "file_write", "generated_doc")


# --------------------------------------------------------------------------- tree walking


def _python_files() -> List[str]:
    out: List[str] = []
    for entry in SCANNED:
        path = os.path.join(BASE_DIR, entry)
        if os.path.isfile(path):
            out.append(entry)
            continue
        for root, dirs, files in os.walk(path):
            dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".git"))
            for name in sorted(files):
                if name.endswith(".py"):
                    out.append(os.path.relpath(os.path.join(root, name), BASE_DIR))
    return sorted(out)


def _module_name(relpath: str) -> str:
    """The dotted module a repository path is imported as."""
    if relpath == "app.py":
        return "app"
    if relpath.endswith("/__init__.py"):
        return relpath[: -len("/__init__.py")].replace("/", ".")
    if relpath.endswith(".py"):
        return relpath[: -len(".py")].replace("/", ".")
    return relpath.replace("/", ".")


def _excluded_files() -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for relpath, reason in EXCLUDED_DIRS.items():
        path = os.path.join(BASE_DIR, relpath)
        if not os.path.isdir(path):
            continue
        total = 0
        for root, dirs, files in os.walk(path):
            dirs[:] = [d for d in dirs if d != "__pycache__"]
            total += sum(1 for name in files if name.endswith(".py"))
        if total:
            counts[relpath] = total
    return counts


def _parse(relpath: str) -> Optional[ast.Module]:
    try:
        with open(os.path.join(BASE_DIR, relpath), encoding="utf-8") as handle:
            return ast.parse(handle.read(), filename=relpath)
    except (SyntaxError, UnicodeDecodeError):
        return None


def _enclosing_symbol(node: ast.AST, parents: Dict[ast.AST, ast.AST]) -> str:
    """The function a node sits in, or <module>."""
    current = parents.get(node)
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return current.name
        current = parents.get(current)
    return "<module>"


def _parents(tree: ast.AST) -> Dict[ast.AST, ast.AST]:
    out: Dict[ast.AST, ast.AST] = {}
    for parent in ast.walk(tree):
        for child in ast.iter_child_nodes(parent):
            out[child] = parent
    return out


def _module_constants(tree: ast.Module) -> Dict[str, str]:
    """Module-level string constants, which is how a child's module name is written."""
    out: Dict[str, str] = {}
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name) \
                and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            out[node.targets[0].id] = node.value.value
    return out


def _dotted(node: ast.AST) -> str:
    """`os.environ.get` from the call's func, so a read can be named in one string."""
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _string(node: Optional[ast.AST]) -> Optional[str]:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


# --------------------------------------------------------------------------- enumeration


class Map:
    def __init__(self) -> None:
        self.occurrences: List[Dict[str, Any]] = []
        self.unknowns: List[Dict[str, Any]] = []
        self.imports: Dict[str, List[str]] = {}
        self.modules: Dict[str, str] = {}
        self.files: List[str] = []
        self.unparsed: List[str] = []

    def add(self, kind: str, path: str, line: int, symbol: str, detail: str,
            extra: Optional[Dict[str, Any]] = None) -> None:
        row = {"kind": kind, "path": path, "line": line, "symbol": symbol, "detail": detail}
        if extra:
            row.update(extra)
        self.occurrences.append(row)

    def unknown(self, path: str, line: int, symbol: str, reason: str, source: str) -> None:
        self.unknowns.append({"path": path, "line": line, "symbol": symbol,
                              "reason": reason, "source": source})


def _imports(relpath: str, module: str, tree: ast.Module, out: Map, known: Dict[str, str]) -> None:
    """Every import, resolved to a module in this tree where it is one."""
    edges: List[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                target = alias.name
                resolved = target if target in known else None
                out.add("import", relpath, node.lineno, "<module>", target,
                        {"resolved": resolved, "boundary": "external" if resolved is None else "internal"})
                if resolved:
                    edges.append(resolved)
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            if node.level:
                # A relative import is relative to the package the module is in.
                package = module.rsplit(".", node.level)[0] if "." in module else ""
                base = ".".join(part for part in (package, base) if part)
            for alias in node.names:
                target = ".".join(part for part in (base, alias.name) if part)
                resolved = target if target in known else (base if base in known else None)
                if resolved is None and base and any(m.startswith(base + ".") for m in known):
                    # `from engine import x` where x is a module: resolve the child.
                    candidate = ".".join(part for part in (base, alias.name) if part)
                    resolved = candidate if candidate in known else None
                out.add("import", relpath, node.lineno, "<module>", target,
                        {"resolved": resolved, "boundary": "external" if resolved is None else "internal"})
                if resolved:
                    edges.append(resolved)
    out.imports[module] = sorted(set(edges))


def _routes(relpath: str, tree: ast.Module, out: Map) -> None:
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            if not isinstance(decorator, ast.Call):
                continue
            name = _dotted(decorator.func)
            if not (name.endswith(".route") or name.endswith(".get") or name.endswith(".post")
                    or name.endswith(".put") or name.endswith(".delete")):
                continue
            path = _string(decorator.args[0]) if decorator.args else None
            methods: List[str] = []
            for keyword in decorator.keywords:
                if keyword.arg == "methods" and isinstance(keyword.value, (ast.List, ast.Tuple)):
                    methods = [m for m in (_string(e) for e in keyword.value.elts) if m]
            if path is None:
                out.unknown(relpath, node.lineno, node.name,
                            "the route path is not a string constant, so the route cannot be named",
                            ast.dump(decorator)[:120])
                continue
            out.add("route", relpath, decorator.lineno, node.name, path,
                    {"methods": methods or ["GET"], "handler": node.name})


def _env_reads(relpath: str, tree: ast.Module, parents: Dict[ast.AST, ast.AST], out: Map) -> None:
    """Reads and writes of the environment, kept apart.

    `os.environ["X"] = value` is not a read, and counting it as one put a test's write into
    the register as the production read of a setting: `tests/test_audit.py:32` and `:57` set
    ARSENAL_RUN_LOG, while the real read is `engine/audit.py:139` through a variable key the
    walk cannot resolve. A write is its own kind, outside the boundary set, because a
    boundary row is about where a value comes from, not where a process put one.
    """
    targets = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Subscript):
                    targets.add(id(target))
        elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Subscript):
            targets.add(id(node.target))
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Subscript):
            targets.add(id(node.target))

    for node in ast.walk(tree):
        symbol = _enclosing_symbol(node, parents)
        if isinstance(node, ast.Subscript) and id(node) in targets \
                and _dotted(node.value) in ("os.environ", "environ"):
            key = _string(node.slice)
            if key:
                out.add("env_write", relpath, node.lineno, symbol, key, {"api": "os.environ[]="})
            else:
                out.unknown(relpath, node.lineno, symbol,
                            "an environment write whose name is a variable, so the variable it "
                            "sets cannot be named", "os.environ[<name>] = ...")
            continue
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if name in ("os.environ.get", "os.getenv", "environ.get", "getenv"):
                key = _string(node.args[0]) if node.args else None
                if key is None:
                    out.unknown(relpath, node.lineno, symbol,
                                "the environment variable's name is not a string constant", name)
                    continue
                out.add("env_read", relpath, node.lineno, symbol, key, {"api": name})
        elif isinstance(node, ast.Subscript) and id(node) not in targets:
            name = _dotted(node.value)
            if name in ("os.environ", "environ"):
                key = _string(node.slice)
                if key is None:
                    out.unknown(relpath, node.lineno, symbol,
                                "the environment variable's name is not a string constant", name)
                    continue
                out.add("env_read", relpath, node.lineno, symbol, key, {"api": name + "[]"})


def _jobs(relpath: str, tree: ast.Module, parents: Dict[ast.AST, ast.AST], out: Map,
          constants: Dict[str, str]) -> None:
    """Job fields, both sides: the dict a parent builds and the keys a child reads."""
    # A job dict is built as `job = {...}` and handed over as `stdin_data=json.dumps(job)`,
    # so the keys are found on the assignment and the call only has to say which name it is.
    built: Dict[Tuple[str, str], ast.Dict] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name) and isinstance(node.value, ast.Dict):
            built[(_enclosing_symbol(node, parents), node.targets[0].id)] = node.value

    for node in ast.walk(tree):
        symbol = _enclosing_symbol(node, parents)
        # the parent's side: a dict handed to run_tool through stdin
        if isinstance(node, ast.Call) and _dotted(node.func).endswith("run_tool"):
            for keyword in node.keywords:
                if keyword.arg != "stdin_data":
                    continue
                payload = keyword.value
                if isinstance(payload, ast.Call) and _dotted(payload.func).endswith("dumps") and payload.args:
                    payload = payload.args[0]
                if isinstance(payload, ast.Name) and (symbol, payload.id) in built:
                    payload = built[(symbol, payload.id)]
                if isinstance(payload, ast.Dict):
                    for key in payload.keys:
                        name = _string(key)
                        if name is None:
                            out.unknown(relpath, getattr(key, "lineno", node.lineno), symbol,
                                        "a job key is not a string constant", ast.dump(key)[:120])
                            continue
                        out.add("job_field_write", relpath, getattr(key, "lineno", node.lineno),
                                symbol, name)
                else:
                    out.unknown(relpath, node.lineno, symbol,
                                "the job's dict is built somewhere the walk does not follow "
                                "(a call, a comprehension, another module)", ast.dump(payload)[:120])
        # the parent's side, the shape this repository actually uses: job = {...} then dumps(job)
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "job" \
                and isinstance(node.value, ast.Dict):
            for key in node.value.keys:
                name = _string(key)
                if name is None:
                    out.unknown(relpath, getattr(key, "lineno", node.lineno), symbol,
                                "a job key is not a string constant", ast.dump(key)[:120])
                    continue
                out.add("job_field_write", relpath, getattr(key, "lineno", node.lineno), symbol, name)
        # the child's side
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) \
                and node.func.attr == "get" and isinstance(node.func.value, ast.Name) \
                and node.func.value.id == "job" and node.args:
            name = _string(node.args[0])
            if name is None:
                out.unknown(relpath, node.lineno, symbol,
                            "a job field is read by a name that is not a string constant",
                            ast.dump(node)[:120])
                continue
            out.add("job_field_read", relpath, node.lineno, symbol, name)
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Name) \
                and node.value.id == "job":
            name = _string(node.slice)
            if name is None:
                out.unknown(relpath, node.lineno, symbol,
                            "a job field is read by a name that is not a string constant",
                            ast.dump(node)[:120])
                continue
            out.add("job_field_read", relpath, node.lineno, symbol, name)
        # the child is started by module name: a link no import graph carries
        if isinstance(node, ast.Call) and _dotted(node.func).endswith("run_tool"):
            for keyword in node.keywords:
                if keyword.arg != "module":
                    continue
                target = _string(keyword.value)
                if target is None and isinstance(keyword.value, ast.Name):
                    target = constants.get(keyword.value.id)
                if target is None:
                    out.unknown(relpath, node.lineno, symbol,
                                "run_tool's module is neither a string nor a module-level constant",
                                ast.dump(keyword.value)[:120])
                    continue
                out.add("child_process", relpath, node.lineno, symbol, target)


def _writes(relpath: str, tree: ast.Module, parents: Dict[ast.AST, ast.AST], out: Map) -> None:
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        symbol = _enclosing_symbol(node, parents)
        name = _dotted(node.func)
        if name in ("open", "io.open", "codecs.open"):
            mode = _string(node.args[1]) if len(node.args) > 1 else None
            for keyword in node.keywords:
                if keyword.arg == "mode":
                    mode = _string(keyword.value)
            if mode and any(flag in mode for flag in ("w", "a", "x", "+")):
                first = node.args[0] if node.args else None
                target = _string(first)
                detail = target or ("name:" + first.id if isinstance(first, ast.Name)
                                    else "<not a name and not a string constant>")
                out.add("file_write", relpath, node.lineno, symbol, detail,
                        {"api": name, "mode": mode})
            continue
        if name.endswith(".write_text") or name.endswith(".write_bytes"):
            out.add("file_write", relpath, node.lineno, symbol, "<the path the object holds>",
                    {"api": name})
            continue
        if name in ("os.replace", "os.rename", "os.remove", "os.unlink", "shutil.copy",
                    "shutil.copyfile", "shutil.rmtree"):
            target = _string(node.args[1]) if len(node.args) > 1 else None
            out.add("file_write", relpath, node.lineno, symbol, target or "<not a string constant>",
                    {"api": name})
            continue
        if name.endswith("json.dump"):
            out.add("file_write", relpath, node.lineno, symbol, "<the handle it was given>",
                    {"api": name})


def _doc_role(node: ast.AST, parents: Dict[ast.AST, ast.AST]) -> str:
    """Whether the module prints this document or reads it.

    A document's link runs from the script that prints it to the file it prints; a test that
    reads the same path is a consumer of that link, not its producer. The role is read from
    the call the path sits in: a write is a printer, anything else is a reference.
    """
    current = parents.get(node)
    while current is not None:
        # `OUT = os.path.join(ROOT, "docs", "X.md")` and its siblings: the name says it is
        # the destination of a write, and the write itself is usually a function away.
        if isinstance(current, ast.Assign) and len(current.targets) == 1 \
                and isinstance(current.targets[0], ast.Name):
            if current.targets[0].id.upper() in ("OUT", "DOC_FILE", "TARGET_FILE", "DEST"):
                return "printer"
        if isinstance(current, ast.Call):
            name = _dotted(current.func)
            if name.endswith("write_text") or name.endswith("write_bytes"):
                return "printer"
            if name in ("open", "io.open", "codecs.open"):
                mode = _string(current.args[1]) if len(current.args) > 1 else None
                for keyword in current.keywords:
                    if keyword.arg == "mode":
                        mode = _string(keyword.value)
                return "printer" if mode and any(f in mode for f in ("w", "a", "x")) else "reference"
        current = parents.get(current)
    return "reference"


def _bound_name(node: ast.AST, parents: Dict[ast.AST, ast.AST]) -> Optional[str]:
    """The name a document's path is assigned to, so a later write can be matched to it."""
    parent = parents.get(node)
    if isinstance(parent, ast.Assign) and len(parent.targets) == 1 \
            and isinstance(parent.targets[0], ast.Name):
        return parent.targets[0].id
    return None


def _generated_docs(relpath: str, tree: ast.Module, out: Map,
                    parents: Optional[Dict[ast.AST, ast.AST]] = None) -> None:
    """The documents a script prints, however the script names the path.

    Two shapes carry one: a module-level constant (`DOC_FILE = .../"docs"/"X.md"`), and a
    path built where it is used (`os.path.join(ROOT, "docs", "X.md")`). The second was
    missing until it mattered: `scripts/impact_map.py` joined the population
    `route_scope.py` hashes, `docs/ROUTE-SCOPE.md` went stale, and the map had recorded
    exactly one generated document - `docs/RUN-PLAN.md` - because it only read the first
    shape. A generated document nobody enumerated is a link nobody knows is missing.
    """
    parents = parents or {}
    seen: Dict[str, int] = {}
    for node in ast.walk(tree):
        symbol = _enclosing_symbol(node, parents) if parents else "<module>"
        # shape 1: a constant that holds the path
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name):
            value = _string(node.value)
            if value and value.endswith(".md") and "docs" in value:
                if "*" in value:
                    out.unknown(relpath, node.lineno, "<module>",
                                "a document pattern, not a document: a glob names a set the "
                                "walk cannot resolve to one file", value)
                    continue
                seen.setdefault(value, node.lineno)
                printer = node.targets[0].id.upper() in ("OUT", "DOC_FILE", "TARGET_FILE", "DEST")
                out.add("generated_doc", relpath, node.lineno, "<module>", value,
                        {"constant": node.targets[0].id, "shape": "constant",
                         "role": "printer" if printer else "reference"})
                continue
        # shape 2b: the path is joined with the / operator: ROOT / "docs" / "X.md"
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            parts: List[Optional[str]] = []
            current: ast.AST = node
            while isinstance(current, ast.BinOp) and isinstance(current.op, ast.Div):
                parts.append(_string(current.right))
                current = current.left
            parts.append(_string(current))
            if "docs" in [part for part in parts if part]:
                name = next((part for part in reversed(parts) if part and part.endswith(".md")), None)
                if name and "*" not in name:
                    document = "docs/" + name
                    if document not in seen:
                        seen[document] = node.lineno
                        bound = _bound_name(node, parents)
                        out.add("generated_doc", relpath, node.lineno, symbol, document,
                                {"shape": "joined with /", "role": _doc_role(node, parents),
                                 "bound_to": bound})
            continue
        # shape 2: the path is built where it is used
        if isinstance(node, ast.Call) and _dotted(node.func) in ("os.path.join", "path.join", "join"):
            parts = [_string(argument) for argument in node.args]
            if "docs" not in [part for part in parts if part]:
                continue
            name = next((part for part in reversed(parts) if part and part.endswith(".md")), None)
            if not name:
                continue
            if "*" in name:
                out.unknown(relpath, node.lineno, symbol,
                            "a document pattern, not a document: a glob names a set the walk "
                            "cannot resolve to one file", name)
                continue
            document = "docs/" + name
            if document in seen:
                continue
            seen[document] = node.lineno
            bound = _bound_name(node, parents)
            out.add("generated_doc", relpath, node.lineno, symbol, document,
                    {"shape": "built where it is used", "role": _doc_role(node, parents),
                     "bound_to": bound})


# --------------------------------------------------------------------------- the registry


def _registry() -> Dict[str, Any]:
    """What the boundary registry names, or the fact that there is none."""
    path = os.path.join(BASE_DIR, REGISTRY_PATH)
    if not os.path.exists(path):
        return {"path": REGISTRY_PATH, "state": "absent", "entries": 0, "keys": []}
    try:
        with open(path, encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError) as exc:
        return {"path": REGISTRY_PATH, "state": "unreadable: %s" % type(exc).__name__,
                "entries": 0, "keys": []}
    rows = document.get("boundaries") or document.get("entries") or document.get("rows") or []
    keys, excluded = [], []
    for row in rows:
        if not isinstance(row, dict):
            continue
        if row.get("covers"):
            # A row claims occurrences by listing them: the claim is the identity, and it
            # carries the symbol, because the same file can read the same field twice.
            for cover in row["covers"]:
                keys.append((cover.get("kind"), cover.get("path"), cover.get("symbol"),
                             cover.get("subject")))
            continue
        keys.append((row.get("kind"), row.get("path"), row.get("symbol"),
                     row.get("name") or row.get("detail")))
    for exclusion in document.get("exclusions") or []:
        if not isinstance(exclusion, dict):
            continue
        for cover in exclusion.get("covers") or []:
            excluded.append((cover.get("kind"), cover.get("path"), cover.get("symbol"),
                             cover.get("subject")))
    return {"path": REGISTRY_PATH, "state": "present", "entries": len(rows), "keys": keys,
            "excluded": excluded,
            "exclusion_reasons": [e.get("reason") for e in (document.get("exclusions") or [])
                                  if isinstance(e, dict)]}


def _registered(occurrence: Dict[str, Any], keys: Sequence[Tuple[Any, ...]]) -> bool:
    """An occurrence is registered when a claim names its kind, path, symbol and subject.

    The symbol is part of the identity because the same file can read the same field twice,
    and the line is not: a claim that survives a function being renamed is a claim about a
    link, not about a position.
    """
    for kind, path, symbol, subject in keys:
        if kind == occurrence["kind"] and path == occurrence["path"] \
                and symbol == occurrence["symbol"] and subject == occurrence["detail"]:
            return True
    return False


# --------------------------------------------------------------------------- the closure


def _stop_kind(path: str) -> Optional[str]:
    """Where the walk stops, and why that is a boundary rather than an omission.

    A closure with no stop rule is the whole repository: `engine/inventory.py` reaches
    `app.py` through a child edge, `app.py` is imported by the test suite's conftest, and
    from there every test is "in the closure". That number is true and useless. The owner's
    rule is the stop: a run entry point, an external boundary, a test, or a fixed contract.
    Each of the three here is one of those, and the kind is recorded so a reader can argue
    with the rule instead of with the count.
    """
    if path == "app.py":
        return "entry"          # the process the routes live in
    if path.startswith("tests/"):
        return "test"           # the witness that covers the change
    if path.startswith("scripts/"):
        return "entry"          # run by hand or by CI, and stops there
    return None


def _witnesses(mapping: Map, module: str) -> Dict[str, Any]:
    """The test files that name this module directly, and how many tests each carries.

    A witness is a file, and the tests inside it are the cases. Both numbers are printed,
    because "one witness" and "41 tests" are different claims and a reader needs to know
    which one was counted.

    The limit is stated rather than hidden: a test that reaches this module *through* the
    app - importing `app` and calling a route - does not name it, and the stop rule at
    `app.py` means the walk does not reach it either. So this is the directly-importing
    witnesses, not the tests that would fail if the module changed.
    """
    rows = []
    for name, targets in mapping.imports.items():
        if not name.startswith("tests.") or module not in targets:
            continue
        path = mapping.modules.get(name, name)
        cases = 0
        full = os.path.join(BASE_DIR, path)
        if os.path.exists(full):
            with open(full, encoding="utf-8") as handle:
                cases = sum(1 for line in handle if line.strip().startswith("def test_"))
        rows.append({"path": path, "test_functions": cases})
    return {
        "files": rows,
        "file_count": len(rows),
        "test_functions": sum(row["test_functions"] for row in rows),
        "counting": "test functions in the file, not collected cases: a parametrised test is "
                    "one function and many cases",
        "limit": "direct importers only. A test that reaches this module through app.py names "
                 "neither it nor the edge, and the stop rule does not walk through app.py.",
    }


def _closure(changed: str, mapping: Map) -> Dict[str, Any]:
    """What a change to one path reaches, read off the imports and the child edges.

    Both directions are followed, because they answer different questions: a dependent
    answers "who is affected", a dependency answers "what does this rely on". A child
    process edge is followed in both directions too, since the parent builds the job and the
    child reads it - and neither imports the other.
    """
    module = _module_name(changed)
    if module not in mapping.modules:
        return {"changed": changed, "module": module, "state": "not a module in the map",
                "dependents": [], "dependencies": [], "edges": []}
    by_target: Dict[str, List[str]] = {}
    for source, targets in mapping.imports.items():
        for target in targets:
            by_target.setdefault(target, []).append(source)

    # A child process is an edge in both directions and no import carries it: the parent
    # builds the job and starts the child by module name, and the child reads the job.
    # `engine/inventory.py` -> `app.py` is this edge and nothing else, which is exactly the
    # link that was missed by hand.
    starts: Dict[str, List[str]] = {}
    started_by: Dict[str, List[str]] = {}
    for occurrence in mapping.occurrences:
        if occurrence["kind"] != "child_process":
            continue
        parent = _module_name(occurrence["path"])
        child = occurrence["detail"]
        starts.setdefault(parent, []).append(child)
        started_by.setdefault(child, []).append(parent)

    def walk(start: str, next_of, stop: bool) -> List[Dict[str, Any]]:
        """Breadth-first over labelled edges; the first edge that reaches a module is its why."""
        seen: Dict[str, str] = {}
        frontier = [start]
        while frontier:
            current = frontier.pop(0)
            for nxt, why in next_of(current):
                if nxt == start or nxt in seen:
                    continue
                seen[nxt] = why
                if stop and _stop_kind(mapping.modules.get(nxt, nxt)):
                    continue
                frontier.append(nxt)
        return [{"module": name, "path": mapping.modules.get(name, name), "why": why,
                 "stop": _stop_kind(mapping.modules.get(name, name))}
                for name, why in sorted(seen.items())]

    def dependents_of(m: str) -> List[Tuple[str, str]]:
        rows = [(parent, "imports this module") for parent in by_target.get(m, [])]
        rows += [(parent, "starts this module as a child process, by module name")
                 for parent in started_by.get(m, [])]
        return rows

    def dependencies_of(m: str) -> List[Tuple[str, str]]:
        rows = [(target, "imported by this module") for target in mapping.imports.get(m, [])]
        rows += [(child, "started by this module as a child process")
                 for child in starts.get(m, [])]
        return rows

    dependents = walk(module, dependents_of, stop=True)
    dependencies = walk(module, dependencies_of, stop=True)
    unbounded = walk(module, dependents_of, stop=False)
    stopped: Dict[str, int] = {}
    for row in dependents:
        if row["stop"]:
            stopped[row["stop"]] = stopped.get(row["stop"], 0) + 1

    edges = []
    for occurrence in mapping.occurrences:
        if occurrence["kind"] == "child_process":
            edges.append({"kind": "child_process", "from": occurrence["path"],
                          "to": occurrence["detail"], "line": occurrence["line"],
                          "symbol": occurrence["symbol"]})
    return {"changed": changed, "module": module, "state": "walked",
            "dependents": dependents, "dependencies": dependencies, "child_edges": edges,
            "witnesses": _witnesses(mapping, module),
            "denominator": {
                "mandatory_paths": len(dependents),
                "stopped_at": stopped,
                "stop_rules": ["app.py: the process the routes live in",
                               "tests/: the witness that covers the change",
                               "scripts/: run by hand or by CI, and stops there"],
                "reached_without_the_stop_rule": len(unbounded),
                "not_walked_through": max(0, len(unbounded) - len(dependents)),
            }}


# --------------------------------------------------------------------------- the map itself


def build() -> Tuple[Dict[str, Any], "Map"]:
    out = Map()
    files = _python_files()
    out.files = files
    known: Dict[str, str] = {}
    for relpath in files:
        known[_module_name(relpath)] = relpath
    out.modules = dict(known)

    for relpath in files:
        tree = _parse(relpath)
        if tree is None:
            out.unparsed.append(relpath)
            continue
        module = _module_name(relpath)
        parents = _parents(tree)
        constants = _module_constants(tree)
        _imports(relpath, module, tree, out, known)
        _routes(relpath, tree, out)
        _env_reads(relpath, tree, parents, out)
        _jobs(relpath, tree, parents, out, constants)
        _writes(relpath, tree, parents, out)
        _generated_docs(relpath, tree, out, parents)

    seen = set()
    unique: List[Dict[str, Any]] = []
    for row in out.occurrences:
        key = (row["kind"], row["path"], row["line"], row["symbol"], row["detail"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)
    duplicates = len(out.occurrences) - len(unique)
    out.occurrences = unique

    registry = _registry()
    by_kind: Dict[str, int] = {kind: 0 for kind in KINDS}
    registered = 0
    for occurrence in out.occurrences:
        by_kind[occurrence["kind"]] = by_kind.get(occurrence["kind"], 0) + 1
        if _registered(occurrence, registry["keys"]):
            registered += 1
    total = len(out.occurrences)

    graph = [k for k in KINDS if k == "import"]
    # A document is a link, but not a boundary occurrence: one document is one link from the
    # script that prints it, however many places mention the path. Counting mentions as
    # boundaries would have made the register's denominator 166 instead of 135, most of it
    # tests reading a document they did not print.
    # A write is an environment boundary occurrence too: it is the environment a read will see.
    # Counting only reads let two writes fall out of the denominator as if correcting a type
    # were a smaller register.
    boundaries = [k for k in KINDS if k in ("env_read", "env_write", "job_field_write",
                                           "job_field_read", "child_process")]
    surfaces = [k for k in KINDS if k in ("route", "file_write", "env_write")]

    def count(kinds: Sequence[str]) -> Dict[str, int]:
        return {kind: by_kind.get(kind, 0) for kind in kinds}

    boundary_total = sum(count(boundaries).values())
    if registry["state"] == "present":
        register = boundaries_module.report(os.path.join(BASE_DIR, REGISTRY_PATH),
                                           out.occurrences, out.unknowns)
    else:
        register = {"state": "absent", "covered": 0, "excluded": 0, "uncovered": boundary_total,
                    "claims": 0, "claims_used": 0, "claims_unused": 0, "rows": 0,
                    "partition": False, "problems": [],
                    "sentence": "no register at %s: %d boundary occurrences and nothing claiming "
                                "any of them" % (REGISTRY_PATH, boundary_total)}
    routes = [o for o in out.occurrences if o["kind"] == "route"]
    writes = [o for o in out.occurrences if o["kind"] == "file_write"]

    document = {
        "tree": BASE_DIR,
        "head": _head(),
        "scanned": {
            "files": len(files),
            "modules": len(known),
            "excluded_files": sum(_excluded_files().values()),
            "of_total": len(files) + sum(_excluded_files().values()),
            "unparsed": out.unparsed,
            "excluded": _excluded_files(),
            "excluded_reasons": EXCLUDED_DIRS,
        },
        "occurrences": {
            "total": total,
            "duplicates_removed": duplicates,
            "by_kind": by_kind,
            "denominators": {
                "graph_links": {
                    "total": sum(count(graph).values()),
                    "by_kind": count(graph),
                    "note": "the map's own edges. They are not the register's denominator: "
                            "a registry of every import is a second copy of the tree.",
                },
                "boundary_occurrences": {
                    "total": boundary_total,
                    "by_kind": count(boundaries),
                    "state": register.get("state", "ok"),
                    "registered": register["covered"],
                    "excluded": register["excluded"],
                    "uncovered": register["uncovered"],
                    "sentence": register["sentence"],
                    "partition": register["partition"],
                    "unknowns": register.get("unknowns") or {},
                    "claims": register["claims"],
                    "claims_used": register["claims_used"],
                    "claims_unused": register["claims_unused"],
                    "problems": register["problems"],
                    "registry": {"path": registry["path"], "state": registry["state"],
                                 "entries": registry["entries"]},
                    "note": "the register's denominator. This is the set a boundary row can "
                            "name, and the set a new occurrence must join.",
                },
                "constant_surfaces": {
                    "route": _route_surface(routes),
                    "file_write": _write_surface(writes),
                    "generated_docs": _doc_surface(out.occurrences),
                    "env_write": _env_write_surface(out.occurrences),
                    "sensitivity": _sensitivity_surface(_register_env_rows()),
                },
            },
            "unknowns": {
                "total": len(out.unknowns),
                "counting": "declared beside the occurrence count, not inside it: an unknown is a "
                            "construct the walk refused to guess at, so it has no occurrence row.",
                "rows": out.unknowns,
            },
        },
        "imports": out.imports,
        "job_reads_without_a_producer": _orphan_job_reads(out.occurrences),
        "occurrences_detail": out.occurrences,
    }
    return document, out


def _register_env_rows() -> List[Dict[str, Any]]:
    """The environment rows of the register, for the two-axis count the map prints."""
    try:
        with open(os.path.join(BASE_DIR, REGISTRY_PATH), encoding="utf-8") as handle:
            document = json.load(handle)
    except (OSError, ValueError):
        return []
    return [row for row in document.get("rows") or [] if row.get("kind") == "env_var"]


def _sensitivity_surface(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Where each environment value comes from, and what it is, counted apart.

    Two axes, printed separately, because a value's origin says nothing about its sensitivity:
    a deployment value can be a connection string carrying a credential, and a configuration
    value can be key material. Job fields are not classified here, and that absence is not a
    finding that a field carries nothing sensitive.
    """
    by_source: Dict[str, int] = {}
    by_sensitivity: Dict[str, int] = {}
    for row in rows:
        by_source[row.get("source_kind")] = by_source.get(row.get("source_kind"), 0) + 1
        by_sensitivity[row.get("sensitivity")] = by_sensitivity.get(row.get("sensitivity"), 0) + 1
    return {
        "rows": len(rows),
        "by_source_kind": dict(sorted(by_source.items(), key=lambda item: str(item[0]))),
        "by_sensitivity": dict(sorted(by_sensitivity.items(), key=lambda item: str(item[0]))),
        "scope": "environment rows only. A job field is not thereby insensitive: a field such as "
                 "`headers` may carry secret material, and that is a separate decision.",
    }


def _env_write_surface(occurrences: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Assignments to `os.environ`, enumerated with their positions.

    A write is not a read. It is kept out of the boundary set so a row cannot claim it as an
    environment read, and it is counted here with its positions so it cannot vanish from the
    totals either: a surface that is declared and then never printed is the same silence as
    one that was never enumerated. A write whose key is a variable is not enumerated as a
    write at all - it lands in `unknowns` with its reason, because the name is not in the
    code.
    """
    rows = [o for o in occurrences if o["kind"] == "env_write"]
    return {
        "total": len(rows),
        "positions": ["%s:%d %s" % (o["path"], o["line"], o["symbol"]) for o in rows],
        "keys": sorted({o["detail"] for o in rows}),
        "note": "a write, not a read: counted here and kept out of the boundary set, so it can "
                "neither be claimed as a read nor disappear from the totals",
    }


def _orphan_job_reads(occurrences: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Job fields the code reads that no parent in this tree writes.

    Two things look the same to the walk and are not: a job field whose producer lives
    somewhere the walk cannot see, and a `job.get(...)` on an object that is not the job at
    all. Both are named here rather than dropped, because the register has to classify each
    one: a row with a hand-named producer, or an exclusion with a reason.
    """
    written = {o["detail"] for o in occurrences if o["kind"] == "job_field_write"}
    reads = [o for o in occurrences if o["kind"] == "job_field_read" and o["detail"] not in written]
    names: Dict[str, List[str]] = {}
    for row in reads:
        names.setdefault(row["detail"], []).append("%s:%d" % (row["path"], row["line"]))
    return {"occurrences": len(reads), "names": sorted(names),
            "where": {name: places for name, places in sorted(names.items())},
            "counting": "each is either a boundary whose producer the walk cannot see, or a "
                        "`job` that is not the job; the register classifies them, this only "
                        "names them"}


def _doc_surface(occurrences: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Documents, by the link each one is: a printer and the file it prints.

    A document mentioned by ten tests is still one link. So the count that matters is the
    distinct (document, printer) pair, and the mentions are kept apart from it - the same
    reason the register's denominator is occurrences and not rows, applied one level down.
    """
    rows = [o for o in occurrences if o["kind"] == "generated_doc"]
    written_names = {(o["path"], o["detail"]) for o in occurrences
                     if o["kind"] == "file_write" and str(o["detail"]).startswith("name:")}
    printers = {(o["detail"], o["path"]) for o in rows
                if o.get("role") == "printer"
                or (o.get("bound_to") and (o["path"], "name:" + o["bound_to"]) in written_names)}
    documents = {o["detail"] for o in rows}
    return {
        "mentions": len(rows),
        "distinct_documents": len(documents),
        "printer_links": len(printers),
        "printers": sorted("%s -> %s" % (path, doc) for doc, path in printers),
        "unprinted": sorted(documents - {doc for doc, _path in printers}),
        "note": "the link is one per (document, printer). A document with no printer in the "
                "walk is either printed somewhere the walk cannot see or not generated at all.",
    }


def _route_surface(routes: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Routes, reconciled against the route table the repository already prints.

    `docs/API.md` is generated from `app.py` by `scripts/api_routes.py`, and the two are
    compared in CI. Counting the same thing a third way is only worth it if the third count
    is shown against the other two: a map that says 105 where the table says 104 is a map
    with a defect, and the number that disagrees is the one to open first.
    """
    paths: Dict[str, int] = {}
    for row in routes:
        paths[row["detail"]] = paths.get(row["detail"], 0) + 1
    api_rows = None
    api_walk = None
    doc = os.path.join(BASE_DIR, "docs", "API.md")
    try:
        sys.path.insert(0, os.path.join(BASE_DIR, "scripts"))
        import api_routes  # the script that prints the table, so the two walks are comparable
        api_walk = len(api_routes.routes())
        if os.path.exists(doc):
            with open(doc, encoding="utf-8") as handle:
                api_rows = sum(1 for line in api_routes.current_block(handle.read()).splitlines()
                               if line.startswith("| `"))
    except Exception:  # noqa: BLE001 - a missing sibling script is a declared unknown, not a crash
        api_rows, api_walk = None, None
    return {
        "total": len(routes),
        "distinct_paths": len(paths),
        "paths_with_more_than_one_registration": {p: n for p, n in sorted(paths.items()) if n > 1},
        "api_doc_rows": api_rows,
        "api_routes_walk": api_walk,
        "agrees_with_the_api_table": ((api_rows == len(routes) and api_walk == len(routes))
                                      if api_rows is not None and api_walk is not None else None),
    }


def _write_surface(writes: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Every write into the tree, by the area that does it.

    403 writes in one number is a number nobody can act on: most of them are tests writing
    their own temporary files, and a register that tried to name them would drown. The area
    is the first classification, and it is derived from the path rather than declared.
    """
    by_area: Dict[str, int] = {"production": 0, "tooling": 0, "test": 0, "other": 0}
    others: Dict[str, int] = {}
    for row in writes:
        path = row["path"]
        if path == "app.py" or path.startswith("engine/"):
            by_area["production"] += 1
        elif path.startswith("scripts/") or path.startswith("harness/"):
            by_area["tooling"] += 1
        elif path.startswith("tests/"):
            by_area["test"] += 1
        else:
            by_area["other"] += 1
            others[path] = others.get(path, 0) + 1
    return {"total": len(writes), "by_area": by_area,
            "other_files": dict(sorted(others.items())),
            "areas": {"production": "app.py and engine/: a write a run makes",
                      "tooling": "scripts/ and harness/: a script run by hand or by CI",
                      "test": "tests/: a test writing its own fixture"},
            "limit": "classified by the WRITER, not the destination. Production code writing a "
                     "temporary file and production code writing into the data tree land in the "
                     "same bucket here. When the write invariant comes, the classification that "
                     "matters is where the write lands, and this one will have to be replaced "
                     "rather than refined."}

def _head() -> Optional[str]:
    try:
        return subprocess.run(["git", "-C", BASE_DIR, "rev-parse", "HEAD"],
                              capture_output=True, text=True).stdout.strip() or None
    except OSError:
        return None


def summary(document: Dict[str, Any]) -> List[str]:
    counts = document["occurrences"]
    denominators = counts["denominators"]
    scanned = document["scanned"]
    graph = denominators["graph_links"]
    boundary = denominators["boundary_occurrences"]
    route = denominators["constant_surfaces"]["route"]
    write = denominators["constant_surfaces"]["file_write"]
    docs = denominators["constant_surfaces"]["generated_docs"]
    unknowns = counts["unknowns"]

    lines = [
        "tree       %s" % (document["head"] or document["tree"]),
        "scanned    %d of %d files (%d left out, named below), %d modules, %d unparsed"
        % (scanned["files"], scanned["of_total"], scanned["excluded_files"],
           scanned["modules"], len(scanned["unparsed"])),
        "",
        "denominators - three, and they are not one ratio",
        "  graph links           %5d   %s" % (graph["total"], "the map's own edges; not the register's"),
        "  boundary occurrences  %5d   %s  (registry %s: %s, %d rows)"
        % (boundary["total"], boundary.get("sentence", "no registry"),
           boundary["registry"]["path"], boundary["registry"]["state"],
           boundary["registry"]["entries"]),
    ]
    if boundary.get("state", "ok") == "ok":
        lines.extend([
            "      claims %d, used %d, unused %d · partition %s · %d problem(s)"
            % (boundary.get("claims", 0), boundary.get("claims_used", 0),
               boundary.get("claims_unused", 0),
               "holds" if boundary.get("partition") else "does NOT hold",
               len(boundary.get("problems") or [])),
            "      %s" % " · ".join("%s %d" % (k, v) for k, v in boundary["by_kind"].items()),
        ])
    else:
        lines.append("      NOT COUNTED: %s" % boundary.get("sentence"))
    env_write = denominators["constant_surfaces"]["env_write"]
    lines.extend([
        "  constant surfaces     route %d (%d distinct paths; api_routes %s, docs/API.md %s, %s) · file_write %d"
        % (route["total"], route["distinct_paths"], route["api_routes_walk"], route["api_doc_rows"],
           "agree" if route["agrees_with_the_api_table"] else "DISAGREE",
           write["total"]),
        "  env classified        %5d   source %s"
        % (denominators["constant_surfaces"]["sensitivity"]["rows"],
           " · ".join("%s %d" % (k, v) for k, v in
                      denominators["constant_surfaces"]["sensitivity"]["by_source_kind"].items())),
        "                        %5s   what the value is: %s"
        % ("", " · ".join("%s %d" % (k, v) for k, v in
                          denominators["constant_surfaces"]["sensitivity"]["by_sensitivity"].items())),
        "  env_write             %5d   %s"
        % (env_write["total"], " · ".join(env_write["positions"]) or "none"),
        "      file_write by area: %s" % " · ".join("%s %d" % (k, v) for k, v in write["by_area"].items()),
        "      limit: %s" % write["limit"],
        "  documents             %5d   mentions over %d distinct document(s), %d printer link(s)"
        % (docs["mentions"], docs["distinct_documents"], docs["printer_links"]),
        "  unknowns              %5d   declared beside the count, not inside it: decided %d, undecided %d"
        % (unknowns["total"], (boundary.get("unknowns") or {}).get("decided", 0),
           (boundary.get("unknowns") or {}).get("undecided", unknowns["total"])),
        "  job reads w/o producer %3d   named for the register to classify: %s"
        % (document["job_reads_without_a_producer"]["occurrences"],
           ", ".join(document["job_reads_without_a_producer"]["names"])),
    ])
    for row in unknowns["rows"][:8]:
        lines.append("      %s:%d %s - %s" % (row["path"], row["line"], row["symbol"], row["reason"]))
    if unknowns["total"] > 8:
        lines.append("      ... %d more" % (unknowns["total"] - 8))
    excluded = scanned["excluded"]
    if excluded:
        lines.append("")
        lines.append("left out, with the reason:")
        for path, total in sorted(excluded.items()):
            lines.append("  %-14s %3d files  %s" % (path, total, scanned["excluded_reasons"][path]))
    return lines


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--json", action="store_true", help="print the whole map")
    parser.add_argument("--changed", action="append", default=[],
                        help="a changed path whose closure to walk (repeatable)")
    args = parser.parse_args(argv)

    document, mapping = build()
    if args.changed:
        document["closures"] = [_closure(path, mapping) for path in args.changed]
    if args.json:
        print(json.dumps(document, indent=2, ensure_ascii=False))
        return 0
    for line in summary(document):
        print(line)
    register_state = (document["occurrences"]["denominators"]["boundary_occurrences"]
                      .get("state", "ok"))
    for closure in document.get("closures") or []:
        print("")
        denominator = closure.get("denominator") or {}
        print("closure of %s (%s): %d mandatory paths, %d dependencies"
              % (closure["changed"], closure["module"], len(closure["dependents"]),
                 len(closure["dependencies"])))
        witnesses = closure.get("witnesses") or {}
        print("  witnesses: %d file(s), %d test function(s) - %s"
              % (witnesses.get("file_count", 0), witnesses.get("test_functions", 0),
                 ", ".join(row["path"] for row in witnesses.get("files") or []) or "none"))
        print("  stopped at %s; without the stop rule it reaches %s, so %s are not walked through"
              % (denominator.get("stopped_at"), denominator.get("reached_without_the_stop_rule"),
                 denominator.get("not_walked_through")))
        for row in closure["dependents"][:12]:
            print("  <- %-40s %s" % (row["path"], row["why"]))
    # A register that cannot be read is a declared failure of this report, not a printout with
    # zeros in it: the map is read by people deciding whether the tree is covered, and "0
    # covered" from a broken file reads as "nothing to cover".
    undecided = (document["occurrences"]["denominators"]["boundary_occurrences"]
                 .get("unknowns") or {}).get("undecided", 0)
    return 1 if register_state == "malformed" or undecided else 0


if __name__ == "__main__":
    sys.exit(main())
