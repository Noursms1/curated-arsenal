"""Two inventories of this tree, from one syntax walk, with their denominators apart.

Two questions about this repository were being answered by memory, and both are answerable
from the code:

* **where does this tree open a network connection, and what stops it** - the syntactic
  network API sites, each with its destination class and its guard state, kept as two
  separate fields because they are two separate questions;
* **where does this tree start executing** - the entrypoints, by two syntactic markers, a
  Flask route in `app.py` and an `if __name__ == "__main__":` guard.

They are two documents and two populations. Nothing here sums them: a route is not a
connection, and a site inside a tool script is not an entrypoint of the product.

**The check this sits beside.** `scripts/net_sites.py` decides at module level: a module that
imports its own client is either listed with the reason it may, or recorded as unguarded with
a decision row, and `tests/test_net_sites.py` fails when that list grows without one. This
walk is the level below it: every site inside those modules, with a role, a destination class
and a guard state, and a registry that fails when a site is not registered. Neither replaces
the other, and this document says so where a reader meets the population.

**What the network walk counts, and what it does not.** It reads Python syntax trees. It
resolves import aliases per module, tracks objects built from `requests.Session()`,
`httpx.Client()`, `httpx.AsyncClient()`, `aiohttp.ClientSession()`,
`urllib.request.build_opener()` and `http.client.HTTP(S)Connection()`, and counts a call as
a site when the canonical name is one the tables below name. A constructor and a call are
counted apart, because a connection happens at the call: `urllib.request.Request(...)` is a
constructor and `urlopen(...)` is the call. A comment, a docstring or a string is never a
site, because the walk reads the tree and not the text.

It cannot prove the absence of a call built at run time - `getattr`, a table of functions,
an `eval` - or of an external binary that opens its own connection. That is why the
document says "zero dynamic inside these patterns" and not "zero".

**What the entrypoint walk counts.** Two markers, `E1` a route decorator in `app.py` and
`E2` a `__main__` guard. Two further kinds sit on rows that are already counted: `E3` the
deployment's own start command, and the module the app starts by name. What it excludes, it
names: the CI workflows, `tests/`, library modules with no guard, and module-level
execution that has no `__main__` guard, which is listed with its count rather than written
as a zero.

    python3 scripts/tree_inventory.py network
    python3 scripts/tree_inventory.py network --write
    python3 scripts/tree_inventory.py entrypoints --check
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import sys
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REGISTRY_PATH = os.path.join(ROOT, "config", "network_sites.json")
NETWORK_DOC = os.path.join(ROOT, "docs", "NETWORK-SITES.md")
ENTRYPOINT_DOC = os.path.join(ROOT, "docs", "ENTRYPOINTS.md")

# The directories a walk of this tree skips: version control and caches only. Everything a
# person committed is in the population, `tests/` and `data/scripts/` included, because a
# connection made by a tool is a connection this tree makes.
SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "node_modules", ".pytest_cache",
                       ".mypy_cache", ".ruff_cache"})

# ------------------------------------------------------------------ the patterns
# Canonical name -> library. A constructor builds an object; a call is where the
# connection happens.
CTOR_LIBRARY = {
    "urllib.request.Request": "urllib",
    "urllib.request.build_opener": "urllib",
    "urllib.request.install_opener": "urllib",
    "http.client.HTTPConnection": "http.client",
    "http.client.HTTPSConnection": "http.client",
    "requests.Session": "requests",
    "httpx.Client": "httpx",
    "httpx.AsyncClient": "httpx",
    "aiohttp.ClientSession": "aiohttp",
    "socket.socket": "socket",
}

CALL_LIBRARY = {
    "urllib.request.urlopen": "urllib",
    "urllib.request.urlretrieve": "urllib",
    "requests.get": "requests", "requests.post": "requests", "requests.put": "requests",
    "requests.patch": "requests", "requests.delete": "requests", "requests.head": "requests",
    "requests.options": "requests", "requests.request": "requests",
    "httpx.get": "httpx", "httpx.post": "httpx", "httpx.put": "httpx",
    "httpx.request": "httpx", "httpx.stream": "httpx",
    "socket.create_connection": "socket", "socket.socketpair": "socket",
}

# A method called on an object built by one of these is a site of that library.
CLIENT_OBJECTS = ("requests.Session", "httpx.Client", "httpx.AsyncClient",
                  "aiohttp.ClientSession", "urllib.request.build_opener",
                  "http.client.HTTPConnection", "http.client.HTTPSConnection",
                  "socket.socket")
CLIENT_METHODS = frozenset({"get", "post", "put", "patch", "delete", "head", "options",
                            "request", "open", "send", "connect", "connect_ex", "stream"})

# The roles a site can have. `unconfirmed` exists so a site the walk cannot place is
# reported rather than guessed: it is never silently called a client.
CLIENT = "client"
SERVER_BIND = "server bind"
UDP = "udp"
PROBE = "probe"
UNCONFIRMED = "unconfirmed"
ROLES = (CLIENT, SERVER_BIND, UDP, PROBE, UNCONFIRMED)

# What a site's destination is. A closed set: a site whose destination is not one of these
# cannot be registered, which is what makes the registry a review rather than a list.
DESTINATIONS = {
    "platform_api": "a bug-bounty platform's own API, at a module constant",
    "deployment_service": "this deployment's own store, notification or pilot endpoint, from its configuration",
    "oast_provider": "the out-of-band callback server",
    "session_verification": "the host the session belongs to",
    "target_itself": "the program's target, through the caller's fetch or the tool's own request",
    "fixed_third_party": "an archive, certificate-transparency or intelligence endpoint, at a module constant",
    "tool_target": "whatever a registry tool decides to request; the request belongs to the run",
    "operator_host": "the host an operator script was pointed at",
    "loopback_control": "a control server or client on 127.0.0.1",
    "wildcard_bind": "a bind on the wildcard address, every interface, to learn a free port; the socket closes before the port is used",
    "test_fixture": "a loopback fixture a test starts for itself",
}

# How a site is limited. Two of these are contracts written once in the registry; the rest
# are per-site states.
GUARD_STATES = {
    "code_enforced": "a check in this tree refuses a destination it was not given; `where` names it",
    "constant_destination": "the destination is a module constant, and nothing checks it at the call",
    "operator_set_destination": "the destination is a deployment setting or an operator argument, and nothing checks it at the call",
    "injected_fetch": "the request is made by a caller-supplied callable; this site is the default",
    "none_stated": "nothing at this site states a limit; `note` says what is true instead",
}


class InventoryError(RuntimeError):
    """The walk or the registry could not answer, with the code a caller can act on."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code
        self.message = message or code


# ------------------------------------------------------------------- the walk
def walked_files() -> List[str]:
    """Every Python file in this tree, by path relative to the repository root.

    Version control and caches are skipped; nothing a person committed is. The test that
    keeps this honest compares it with `git ls-files '*.py'`, so the denominator cannot
    drift into "the files I felt like walking".
    """
    found: List[str] = []
    for root, dirs, names in os.walk(ROOT):
        dirs[:] = sorted(name for name in dirs if name not in SKIP_DIRS)
        for name in sorted(names):
            if name.endswith(".py"):
                found.append(os.path.relpath(os.path.join(root, name), ROOT).replace(os.sep, "/"))
    return sorted(found)


def python_tree_hash(files: Optional[Sequence[str]] = None) -> str:
    """A hash over the paths and the contents of the Python files this walk reads.

    Python only, on purpose. The registry this is written into is JSON and the documents
    are generated from it, so a data edit or a regeneration must not invalidate the
    measurement of the code it measured. Paths are part of the input, so a rename moves it.
    """
    digest = hashlib.sha256()
    for rel in sorted(files if files is not None else walked_files()):
        digest.update(rel.encode("utf-8"))
        digest.update(b"\0")
        with open(os.path.join(ROOT, rel), "rb") as handle:
            digest.update(hashlib.sha256(handle.read()).digest())
        digest.update(b"\0")
    return digest.hexdigest()[:16]


def hash_problem(registry: Dict[str, Any],
                 files: Optional[Sequence[str]] = None) -> Optional[str]:
    """Whether the registry's measured hash still names this tree, and why not."""
    measured = str(registry.get("measured_python_tree_hash") or "").strip()
    if not measured:
        return "the registry carries no measured_python_tree_hash"
    current = python_tree_hash(files)
    if measured != current:
        return ("measured_python_tree_hash is %s but the Python files in this tree hash to "
                "%s: the measurement is stale" % (measured, current))
    return None


def _source(rel: str) -> str:
    with open(os.path.join(ROOT, rel), encoding="utf-8", errors="replace") as handle:
        return handle.read()


def _aliases(tree: ast.AST) -> Dict[str, str]:
    """Every local name that stands for a module or an attribute, resolved."""
    out: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.asname:
                    out[alias.asname] = alias.name
                else:
                    head = alias.name.split(".")[0]
                    out[head] = head
        elif isinstance(node, ast.ImportFrom):
            base = node.module or ""
            for alias in node.names:
                local = alias.asname or alias.name
                out[local] = ("%s.%s" % (base, alias.name)) if base else alias.name
    return out


def _dotted(node: ast.AST, aliases: Dict[str, str]) -> str:
    parts: List[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(aliases.get(node.id, node.id))
    elif isinstance(node, ast.Call):
        parts.append(_dotted(node.func, aliases) + "()")
    elif isinstance(node, ast.Subscript):
        parts.append(_dotted(node.value, aliases) + "[]")
    else:
        parts.append("?")
    return ".".join(reversed(parts))


def _scopes(tree: ast.AST) -> List[Tuple[str, int, int]]:
    """Every function and method, with the qualified name a reader can find it by."""
    out: List[Tuple[str, int, int]] = []

    def walk(node: ast.AST, prefix: str) -> None:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.ClassDef):
                walk(child, prefix + child.name + ".")
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                name = prefix + child.name
                out.append((name, child.lineno, getattr(child, "end_lineno", child.lineno)))
                walk(child, name + ".")
            else:
                walk(child, prefix)

    walk(tree, "")
    return out


def _enclosing(scopes: Sequence[Tuple[str, int, int]], line: int) -> str:
    best, width = "<module>", 10 ** 9
    for name, start, end in scopes:
        if start <= line <= end and (end - start) < width:
            best, width = name, end - start
    return best


def _role_of(rel: str, line: int, library: str, lines: Sequence[str]) -> str:
    """What the site does: reach out, listen, send a datagram, or probe a port.

    Read from the call and the few lines after it, and never guessed: a site the window
    cannot place is `unconfirmed`, and the document counts it rather than calling it a
    client.
    """
    if library in ("requests", "httpx", "aiohttp", "urllib", "http.client"):
        return CLIENT
    window = "\n".join(lines[line - 1:line + 6])
    if "SOCK_DGRAM" in window:
        return UDP
    if "connect_ex" in window:
        return PROBE
    if ".bind(" in window:
        return SERVER_BIND
    if ".connect(" in window or "create_connection" in window:
        return CLIENT
    return UNCONFIRMED


def scan_source(rel: str, source: str) -> List[Dict[str, Any]]:
    """Every syntactic network API site in one file, read from its source text."""
    sites: List[Dict[str, Any]] = []
    if True:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return sites
        aliases = _aliases(tree)
        scopes = _scopes(tree)
        lines = source.splitlines()
        handles: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
                callee = _dotted(node.value.func, aliases)
                if callee in CLIENT_OBJECTS:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            handles[target.id] = callee
        counts: Dict[Tuple[str, str], int] = {}
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            callee = _dotted(node.func, aliases)
            library = kind = None
            written = callee
            if callee in CTOR_LIBRARY:
                library, kind = CTOR_LIBRARY[callee], "constructor"
            elif callee in CALL_LIBRARY:
                library, kind = CALL_LIBRARY[callee], "call"
            else:
                head, _, method = callee.rpartition(".")
                if head in handles and method in CLIENT_METHODS:
                    library, kind = CTOR_LIBRARY.get(handles[head], handles[head].split(".")[0]), "call"
                    written = "%s (%s)" % (callee, handles[head])
            if kind is None:
                continue
            function = _enclosing(scopes, node.lineno)
            key = (function, written)
            counts[key] = counts.get(key, 0) + 1
            sites.append({
                "file": rel,
                "function": function,
                "call": written,
                "occurrence": counts[key],
                "kind": kind,
                "library": library,
                "role": _role_of(rel, node.lineno, library, lines),
                "line": node.lineno,
            })
    return sites


def scan_network_sites(files: Optional[Iterable[str]] = None) -> List[Dict[str, Any]]:
    """Every syntactic network API site in the tree, in file order."""
    sites: List[Dict[str, Any]] = []
    for rel in sorted(files if files is not None else walked_files()):
        try:
            source = _source(rel)
        except OSError:
            continue
        sites.extend(scan_source(rel, source))
    return sites


# ------------------------------------------------------------------ the registry
def load_registry(path: Optional[str] = None) -> Dict[str, Any]:
    with open(path or REGISTRY_PATH, encoding="utf-8") as handle:
        return json.load(handle)


def _identity(row: Dict[str, Any]) -> Tuple[str, str, str, int]:
    return (str(row.get("file")), str(row.get("function")), str(row.get("call")),
            int(row.get("occurrence") or 1))


def registry_problems(sites: Sequence[Dict[str, Any]],
                      registry: Dict[str, Any]) -> Dict[str, List[Dict[str, Any]]]:
    """Every site registered once, every entry naming a site, nothing registered twice.

    A new site that nobody classified is the failure this exists for: it is reported by
    identity, and the check that reads this refuses it.
    """
    registered = {_identity(row): row for row in registry.get("sites") or []}
    seen: Dict[Tuple[str, str, str, int], int] = {}
    for row in registry.get("sites") or []:
        key = _identity(row)
        seen[key] = seen.get(key, 0) + 1
    duplicates = [{"identity": list(key), "count": n} for key, n in sorted(seen.items()) if n > 1]
    unregistered = [row for row in sites if _identity(row) not in registered]
    stale = [row for key, row in sorted(registered.items())
             if key not in {_identity(site) for site in sites}]
    for row in registry.get("sites") or []:
        if row.get("destination") not in DESTINATIONS:
            stale.append({"identity": list(_identity(row)), "why": "destination not in the closed set"})
        guard = row.get("guard")
        if guard not in GUARD_STATES and guard not in (registry.get("contracts") or {}):
            stale.append({"identity": list(_identity(row)), "why": "guard not in the closed set"})
        if guard == "none_stated" and not str(row.get("note") or "").strip():
            stale.append({"identity": list(_identity(row)), "why": "none_stated with no note"})
        if guard == "code_enforced" and not str(row.get("where") or "").strip():
            stale.append({"identity": list(_identity(row)), "why": "code_enforced with no where"})
    return {"unregistered": unregistered, "stale": stale, "duplicates": duplicates}


# ---------------------------------------------------------------- the entrypoints
MAIN_GUARD = "__main__"


def _has_main_guard(tree: ast.AST) -> bool:
    for node in tree.body:
        if isinstance(node, ast.If) and MAIN_GUARD in ast.unparse(node):
            return True
    return False


def routes_from_source(source: str) -> List[Dict[str, Any]]:
    """E1: one entrypoint per decorated handler in app.py."""
    tree = ast.parse(source)
    rows: List[Dict[str, Any]] = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for decorator in node.decorator_list:
            call = decorator if isinstance(decorator, ast.Call) else None
            target = call.func if call else decorator
            name = target.attr if isinstance(target, ast.Attribute) else ""
            if name not in ("route", "get", "post", "put", "patch", "delete"):
                continue
            rule = ""
            methods = name.upper() if name != "route" else ""
            if call is not None:
                if call.args and isinstance(call.args[0], ast.Constant):
                    rule = str(call.args[0].value)
                for keyword in call.keywords:
                    if keyword.arg == "methods" and isinstance(keyword.value, (ast.List, ast.Tuple)):
                        methods = ",".join(str(item.value) for item in keyword.value.elts
                                           if isinstance(item, ast.Constant))
            rows.append({"kind": "http route", "file": "app.py",
                         "qualified": "app." + node.name,
                         "detail": "%s %s" % (methods or "GET", rule), "line": node.lineno})
    return rows


def cli_row_from_source(rel: str, source: str) -> Optional[Dict[str, Any]]:
    """E2: the entrypoint a file declares with a `__main__` guard, if it declares one."""
    rows: List[Dict[str, Any]] = []
    if True:
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return None
        for node in tree.body:
            if not isinstance(node, ast.If) or MAIN_GUARD not in ast.unparse(node):
                continue
            called = []
            for child in ast.walk(node):
                if isinstance(child, ast.Call):
                    func = child.func
                    name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", "")
                    if name:
                        called.append(name)
            rows.append({"kind": "cli script", "file": rel,
                         "qualified": rel[:-3].replace("/", ".") + ".__main__",
                         "detail": "calls " + ",".join(dict.fromkeys(called)) if called else "top level",
                         "line": node.lineno})
            break
    return rows[0] if rows else None


def _cli_rows(files: Sequence[str]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for rel in files:
        try:
            source = _source(rel)
        except OSError:
            continue
        row = cli_row_from_source(rel, source)
        if row:
            rows.append(row)
    return rows


def _deployment() -> Dict[str, Any]:
    """E3, and the schedule question, read from the deployment's own files."""
    out: Dict[str, Any] = {"start": [], "scheduled": [], "checked": []}
    railway = os.path.join(ROOT, "railway.json")
    if os.path.exists(railway):
        with open(railway, encoding="utf-8") as handle:
            command = str((json.load(handle).get("deploy") or {}).get("startCommand") or "")
        out["checked"].append("railway.json deploy.startCommand")
        if command:
            out["start"].append({"file": "railway.json", "detail": command})
    vercel = os.path.join(ROOT, "vercel.json")
    if os.path.exists(vercel):
        with open(vercel, encoding="utf-8") as handle:
            document = json.load(handle)
        out["checked"].append("vercel.json functions and crons")
        for path in sorted((document.get("functions") or {})):
            out["start"].append({"file": "vercel.json", "detail": "function %s" % path})
        for entry in document.get("crons") or []:
            out["scheduled"].append({"file": "vercel.json", "detail": str(entry)})
    workflows = os.path.join(ROOT, ".github", "workflows")
    if os.path.isdir(workflows):
        out["checked"].append(".github/workflows/*.yml schedule triggers")
        for name in sorted(os.listdir(workflows)):
            if not name.endswith((".yml", ".yaml")):
                continue
            body = open(os.path.join(workflows, name), encoding="utf-8").read()
            if "schedule:" in body or "cron:" in body:
                out["scheduled"].append({"file": ".github/workflows/" + name,
                                         "detail": "a schedule trigger"})
    return out


def _module_entrypoints() -> Dict[str, str]:
    """Modules app.py starts by name, read from app.py rather than from memory."""
    tree = ast.parse(_source("app.py"))
    out: Dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) \
                and isinstance(node.value.value, str) and node.value.value.startswith("engine."):
            for target in node.targets:
                if isinstance(target, ast.Name) and target.id.endswith("_MODULE"):
                    out[node.value.value] = "%s (%s)" % (target.id, node.lineno)
    return out


def top_level_from_source(rel: str, source: str) -> Optional[Dict[str, Any]]:
    """Modules with no `__main__` guard whose body runs when the module is imported.

    Outside the E1+E2 denominator and listed anyway, because "no entrypoint here" is not
    the same claim as "nothing runs here". A guarded import (`try: import x except
    ImportError: ...`) is not execution and is not listed.
    """
    if rel.startswith("tests/"):
        return None
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return None
    if _has_main_guard(tree):
        return None
    if True:
        hits = []
        for node in tree.body:
            if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant):
                continue
            if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef,
                                 ast.AsyncFunctionDef, ast.ClassDef, ast.Assign, ast.AnnAssign)):
                continue
            if isinstance(node, ast.Try):
                body_imports = all(isinstance(b, (ast.Import, ast.ImportFrom)) for b in node.body)
                handler_imports = all(
                    all(isinstance(b, (ast.Import, ast.ImportFrom, ast.Pass, ast.Raise,
                                      ast.Assign, ast.AnnAssign)) for b in handler.body)
                    for handler in node.handlers)
                if body_imports and handler_imports:
                    continue
            if isinstance(node, ast.If) and "TYPE_CHECKING" in ast.unparse(node.test):
                continue
            hits.append("%s:%d" % (type(node).__name__, node.lineno))
    if not hits:
        return None
    return {"file": rel, "detail": ", ".join(hits[:4])}


def _top_level_execution(files: Sequence[str]) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    for rel in files:
        try:
            source = _source(rel)
        except OSError:
            continue
        row = top_level_from_source(rel, source)
        if row:
            rows.append(row)
    return rows


def scan_entrypoints(files: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    walked = sorted(files if files is not None else walked_files())
    routes = routes_from_source(_source("app.py"))
    cli = _cli_rows(walked)
    modules = _module_entrypoints()
    rows = routes + cli
    for row in rows:
        if row["kind"] == "cli script" and row["file"][:-3].replace("/", ".") in modules:
            row["kind"] = "cli script, module entrypoint"
    if any(row["file"] == "app.py" for row in rows):
        for row in rows:
            if row["file"] == "app.py" and row["kind"] == "cli script":
                row["kind"] = "cli script, deployment start"
    rows.sort(key=lambda row: (row["file"], row["line"]))
    return {
        "rows": rows,
        "deployment": _deployment(),
        "modules": modules,
        "top_level": _top_level_execution(walked),
        "routes": routes,
        "cli": cli,
    }


# ------------------------------------------------------------------ the documents
def _counts(values: Iterable[str]) -> List[Tuple[str, int]]:
    out: Dict[str, int] = {}
    for value in values:
        out[value] = out.get(value, 0) + 1
    return sorted(out.items(), key=lambda item: (-item[1], item[0]))


def network_document(sites: Sequence[Dict[str, Any]], registry: Dict[str, Any],
                     problems: Dict[str, List[Dict[str, Any]]]) -> str:
    registered = {_identity(row): row for row in registry.get("sites") or []}
    lines = [
        "# Network sites: every syntactic network API call, and what limits it",
        "",
        "<!-- BEGIN generated: network sites -->",
        "",
        "Generated by `scripts/tree_inventory.py network --write`. **Denominator: %s** - "
        "%d site(s) in %d Python file(s) of this tree, counted by a syntax walk and not by a "
        "search of the text." % (registry.get("denominator") or "syntactic network API sites",
                                 len(sites), len({row["file"] for row in sites})),
        "",
        "A site is a syntactic call, not a connection: a constructor builds an object and the "
        "connection happens at the call that follows it. The two are counted apart.",
        "",
        "**Measured at `%s` over the %d Python files this walk reads.** The hash covers their "
        "paths and their contents and nothing else: not this registry, not the documents "
        "generated from it, so a data edit does not invalidate the measurement of the code. "
        "`--check` recomputes it and fails when it has moved." % (
            registry.get("measured_python_tree_hash") or "no recorded hash",
            len(walked_files())),
        "",
        "## What this inventory cannot say",
        "",
    ]
    for limit in registry.get("limits") or []:
        lines.append("- %s" % limit)
    lines += [
        "",
        "## The check this sits beside",
        "",
        "`scripts/net_sites.py` decides at module level: a module that imports its own client is "
        "either listed with the reason it may open a connection, or recorded as unguarded with a "
        "decision row in `config/net_sites_decisions.json`, and `tests/test_net_sites.py` fails "
        "when that list grows without one. This inventory is the level below it: every syntactic "
        "site inside those modules, each with its role, its destination class and its guard "
        "state, and a registry that fails when a site is not registered. A module can be listed "
        "there and still carry a site whose destination is wrong; that is what this walk is for, "
        "and neither check replaces the other.",
        "",
        "## Roles",
        "",
        "| role | site(s) | what it is |",
        "| --- | --- | --- |",
    ]
    role_words = {
        CLIENT: "a request or a connect",
        SERVER_BIND: "a socket bound to a port",
        UDP: "a datagram socket",
        PROBE: "a connect that reports a refusal instead of raising (`connect_ex`)",
        UNCONFIRMED: "the walk could not place it; it is not called a client",
    }
    for role, count in _counts(row["role"] for row in sites):
        lines.append("| `%s` | %d | %s |" % (role, count, role_words.get(role, "")))
    lines += [
        "",
        "## Destination classes",
        "",
        "| destination | site(s) | what it is |",
        "| --- | --- | --- |",
    ]
    for name, count in _counts(row["destination"] for row in registered.values()):
        lines.append("| `%s` | %d | %s |" % (name, count, DESTINATIONS.get(name, "")))
    lines += [
        "",
        "## Guard states",
        "",
        "| guard | site(s) | what it claims |",
        "| --- | --- | --- |",
    ]
    for name, count in _counts(row["guard"] for row in registered.values()):
        if name in GUARD_STATES:
            lines.append("| `%s` | %d | %s |" % (name, count, GUARD_STATES[name]))
        else:
            lines.append("| `%s` | %d | the contract of that name, written below |" % (name, count))
    lines += [
        "",
        "## Two axes over the same rows",
        "",
        "The two tables above are two axes over one population, not two populations. Every site "
        "carries one destination class and one guard state, and it appears once in each table: "
        "the destination says where the call points, the guard says what limits it there. Nothing "
        "is counted twice, and not because the sets are disjoint - they are not the same question, "
        "so a site answering both is one row with two answers. The eight `scripts/` control sites "
        "carry `loopback_control` and `loopback_only` at once. %d destination class(es) and %d "
        "guard state(s) each sum to the same %d registered site(s)."
        % (len(set(row["destination"] for row in registered.values())),
           len(set(row["guard"] for row in registered.values())),
           len(registered)),
        "",
    ]
    lines += ["", "## The contracts, written once", ""]
    for name, contract in sorted((registry.get("contracts") or {}).items()):
        lines.append("**`%s`** - %s" % (name, contract.get("condition") or ""))
        lines.append("")
        lines.append("> %s" % (contract.get("statement") or ""))
        lines.append("")
        if contract.get("where"):
            lines.append("*Stated at* %s." % contract["where"])
        for gap in contract.get("does_not_cover") or []:
            lines.append("")
            lines.append("*Does not cover*: %s." % gap)
        lines.append("")
    lines += [
        "## Every site",
        "",
        "Identity is file, function, call and the call's order inside that function; the line "
        "number is here to help a reader find it and is not part of the identity.",
        "",
        "| # | file:line | function | call | kind | role | destination | guard |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    for index, site in enumerate(sites, 1):
        row = registered.get(_identity(site)) or {}
        guard = str(row.get("guard") or "unregistered")
        if row.get("where"):
            guard += " (%s)" % row["where"]
        if row.get("note"):
            guard += " - %s" % row["note"]
        lines.append("| %d | `%s:%d` | `%s` | `%s` | %s | %s | %s | %s |" % (
            index, site["file"], site["line"], site["function"], site["call"],
            site["kind"], site["role"], row.get("destination") or "unregistered", guard))
    lines += ["", "## What is not registered", ""]
    if not any(problems.values()):
        lines.append("Nothing. Every site the walk found is registered once, and every "
                     "registered row names a site the walk found.")
    else:
        for row in problems["unregistered"]:
            lines.append("- unregistered: `%s` `%s` `%s` #%d at line %d" % (
                row["file"], row["function"], row["call"], row["occurrence"], row["line"]))
        for row in problems["stale"]:
            lines.append("- stale: %s %s" % (row.get("identity"), row.get("why") or "no matching site"))
        for row in problems["duplicates"]:
            lines.append("- duplicate: %s registered %d times" % (row["identity"], row["count"]))
    lines += ["", "<!-- END generated: network sites -->", ""]
    return "\n".join(lines)


def entrypoints_document(scan: Dict[str, Any]) -> str:
    rows = scan["rows"]
    deployment = scan["deployment"]
    lines = [
        "# Entrypoints: where this tree starts executing",
        "",
        "<!-- BEGIN generated: entrypoints -->",
        "",
        "Generated by `scripts/tree_inventory.py entrypoints --write`. **Denominator: E1+E2** - "
        "a route decorator in `app.py` (E1) and an `if __name__ == \"__main__\":` guard (E2). "
        "%d entrypoint(s) over %d file(s)." % (len(rows), len({row["file"] for row in rows})),
        "",
        "E3 and the module entrypoints are kinds on rows that are already counted, not extra "
        "rows: the deployment's start command resolves to a file E1 or E2 already names, and a "
        "module `app.py` starts by name is a file with a guard.",
        "",
        "## By kind",
        "",
        "| kind | entrypoint(s) |",
        "| --- | --- |",
    ]
    for kind, count in _counts(row["kind"] for row in rows):
        lines.append("| %s | %d |" % (kind, count))
    lines += [
        "",
        "## What is outside this denominator, named",
        "",
        "- **The five CI workflows** - `ci.yml`, `engine-answer-gate.yml`, `proof-pack-sample.yml`, "
        "`android-emulator.yml`, `capital-ott-probe.yml`. They run this repository's code, but "
        "they are GitHub's entrypoints rather than this tree's, so they are excluded by name and "
        "not counted above.",
        "- **`tests/`** - no file there carries a `__main__` guard, and the suite is started by "
        "pytest, which is pytest's entrypoint.",
        "- **Library modules with no guard** - a module is not an entrypoint unless something "
        "starts it.",
        "- **Module-level execution with no `__main__` guard** - %d file(s) outside `tests/`, "
        "listed below. It is outside E1+E2 and it is not zero; the count is here so its absence "
        "is not written as a fact." % len(scan["top_level"]),
        "",
        "## Scheduled jobs",
        "",
    ]
    if deployment["scheduled"]:
        for row in deployment["scheduled"]:
            lines.append("- %s: %s" % (row["file"], row["detail"]))
    else:
        lines.append("Zero, and checked rather than assumed. No `crons` entry in `vercel.json` "
                     "and no `schedule:` trigger in any workflow. Checked at: %s."
                     % ", ".join(deployment["checked"]))
    lines += ["", "## The deployment's start commands, and the modules the app starts", ""]
    for row in deployment["start"]:
        lines.append("- %s: `%s`" % (row["file"], row["detail"]))
    for module, where in sorted(scan["modules"].items()):
        lines.append("- module `%s`, started by `app.py` - %s" % (module, where))
    lines += [
        "",
        "## Module-level execution with no `__main__` guard",
        "",
        "| file | what runs at import |",
        "| --- | --- |",
    ]
    for row in scan["top_level"]:
        lines.append("| `%s` | %s |" % (row["file"], row["detail"]))
    lines += [
        "",
        "## Every entrypoint",
        "",
        "Identity is the file, the qualified name and the kind. No line number is carried: a line "
        "moves when anything above it changes length, and a document that has to be regenerated "
        "for an edit that moved no entrypoint is noise, not evidence.",
        "",
        "| # | file | qualified name | kind | detail |",
        "| --- | --- | --- | --- | --- |",
    ]
    for index, row in enumerate(rows, 1):
        lines.append("| %d | `%s` | `%s` | %s | %s |" % (
            index, row["file"], row["qualified"], row["kind"], row["detail"]))
    lines += ["", "<!-- END generated: entrypoints -->", ""]
    return "\n".join(lines)


# ----------------------------------------------------------------------- main
def _write(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", choices=("network", "entrypoints"))
    parser.add_argument("--write", action="store_true", help="write the document")
    parser.add_argument("--check", action="store_true", help="fail when it is out of date")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.inventory == "network":
        sites = scan_network_sites()
        registry = load_registry()
        problems = registry_problems(sites, registry)
        text = network_document(sites, registry, problems)
        path = NETWORK_DOC
        summary = {"sites": len(sites), "registered": len(registry.get("sites") or []),
                   "problems": {name: len(rows) for name, rows in problems.items()}}
    else:
        scan = scan_entrypoints()
        text = entrypoints_document(scan)
        path = ENTRYPOINT_DOC
        summary = {"entrypoints": len(scan["rows"]),
                   "top_level": len(scan["top_level"]),
                   "scheduled": len(scan["deployment"]["scheduled"])}

    if args.json:
        print(json.dumps(summary, indent=2, sort_keys=True))
    if args.write:
        _write(path, text)
        print("wrote %s: %s" % (os.path.relpath(path, ROOT),
                                ", ".join("%s %s" % (k, v) for k, v in sorted(summary.items())
                                          if not isinstance(v, dict))))
        return 0
    if args.check:
        current = open(path, encoding="utf-8").read() if os.path.exists(path) else ""
        if current != text:
            print("%s is out of date: run python3 scripts/tree_inventory.py %s --write"
                  % (os.path.relpath(path, ROOT), args.inventory))
            return 1
        if args.inventory == "network":
            registry = load_registry()
            problems = registry_problems(scan_network_sites(), registry)
            if any(problems.values()):
                for name, rows in problems.items():
                    for row in rows:
                        print("%s: %s" % (name, row))
                return 1
            stale_hash = hash_problem(registry)
            if stale_hash:
                print(stale_hash)
                return 1
        print("the inventory is current: %d %s" % (
            summary.get("sites") or summary.get("entrypoints"),
            "site(s)" if args.inventory == "network" else "entrypoint(s)"))
        return 0
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
