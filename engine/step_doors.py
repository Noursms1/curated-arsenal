# -*- coding: utf-8 -*-
"""Every door in this tree that can start a step, and whether it installs the reading.

The failure this module exists to answer: a policy sentence was read in one place and
the step executed from another, so the reading never governed the action. The question
is not "does the new code work" but "how many doors are there, and how many are shut".

So this is a count, not an opinion. It reads the app's own source and lists every route
whose body reaches a helper that starts work - a tool run, a recon chain, a scan
pipeline, a validation re-issue - and says for each one whether that body also takes a
step reading. A route that starts work without the reading is a door standing open, and
it is listed by name rather than summarised away.

Two things it cannot see, and says so instead of guessing:

* A path outside the app - a script in scripts/ or hunt-scripts/ that sends requests on
  its own. Those are listed separately as unverified: this module can see that they
  exist, not whether they read a policy.
* A door that reaches the helper through another function this module does not follow.
  The list is by direct call, which is the honest limit of a static read of one file.

Nothing here imports the app or runs anything: it is a read of the source, so it can run
in a test, in CI, and by hand.
"""
from __future__ import annotations

import ast
import os
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

STEP_HELPERS: Tuple[str, ...] = (
    "_run_one",
    "runner.run_tool",
    "recon.run",
    "pipeline.run",
    "_validate",
)

READING_HELPERS: Tuple[str, ...] = (
    "_step_reading",
    "_step_or_deny",
    "_record_step",
)

ROUTES_FILE = "app.py"


def _dotted(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return "%s.%s" % (base, node.attr) if base else node.attr
    if isinstance(node, ast.Name):
        return node.id
    return None


def _calls(node: ast.AST) -> Iterable[str]:
    for child in ast.walk(node):
        if isinstance(child, ast.Call):
            name = _dotted(child.func)
            if name:
                yield name


def _references_a_transport(node: ast.AST) -> Iterable[str]:
    """Transport functions a module names without calling them.

    A module that fetches through a fetcher it was handed still fetches, and its
    default is the transport itself: `fetch = fetcher or http.fetch` makes no call
    of its own, and a call-only reading stopped seeing engine.recon as a module
    that opens connections at all. The reference is the evidence.
    """
    for child in ast.walk(node):
        if isinstance(child, ast.Attribute):
            name = _dotted(child)
            # Only a fetch function: http.client and urllib3 are named by modules
            # that patch or wrap the transport, and naming it is not fetching.
            if name in REFERENCE_NAMES:
                yield name


def _route_path(decorators: Sequence[ast.AST]) -> Optional[str]:
    for decorator in decorators:
        if not isinstance(decorator, ast.Call):
            continue
        name = _dotted(decorator.func)
        if name not in ("app.route", "app.get", "app.post"):
            continue
        if decorator.args and isinstance(decorator.args[0], ast.Constant):
            return str(decorator.args[0].value)
    return None


def routes(repo: str) -> List[Dict[str, Any]]:
    """Every route in the app, with the step helpers it reaches and the reading it takes."""
    path = os.path.join(repo, ROUTES_FILE)
    with open(path, "r", encoding="utf-8") as handle:
        tree = ast.parse(handle.read(), filename=path)
    rows: List[Dict[str, Any]] = []
    for node in tree.body:
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        route = _route_path(node.decorator_list)
        if route is None:
            continue
        called = set(_calls(node))
        starts = sorted(name for name in STEP_HELPERS if name in called)
        reads = sorted(name for name in READING_HELPERS if name in called)
        rows.append({
            "route": route,
            "function": node.name,
            "line": node.lineno,
            "starts": starts,
            "reads": reads,
            "door": bool(starts),
            "shut": bool(starts) and bool(reads),
        })
    return rows


def scripts(repo: str) -> List[Dict[str, Any]]:
    """Paths outside the app that can send a request on their own: named, not verified."""
    found: List[Dict[str, Any]] = []
    for folder in ("scripts", "hunt-scripts"):
        base = os.path.join(repo, folder)
        if not os.path.isdir(base):
            continue
        for name in sorted(os.listdir(base)):
            if not name.endswith(".py"):
                continue
            full = os.path.join(base, name)
            try:
                with open(full, "r", encoding="utf-8") as handle:
                    source = handle.read()
            except OSError:
                continue
            sends = []
            for token in ("requests.", "urlopen(", "http.client", "aiohttp"):
                if token in source:
                    sends.append(token)
            if sends:
                found.append({
                    "path": "%s/%s" % (folder, name),
                    "sends": sends,
                    "verified": False,
                    "why": ("this module reads the app's routes; a script outside it is "
                            "named here and its policy reading is not verifiable from here"),
                })
    return found


# Work the app does inside its own process, where no route sees it. A fetch made here
# still sends traffic to someone's host, so it is a door by the same definition.
IN_PROCESS_FILES = ("engine/recon.py",)
IN_PROCESS_CALLS = ("http.fetch", "endpoints.extract", "endpoints.from_spec")
IN_PROCESS_GUARDS = ("fetch_forbidden", "_posture")


def in_process(repo: str) -> List[Dict[str, Any]]:
    """Fetch sites inside the app's own process, and whether the program's rule reaches them."""
    found: List[Dict[str, Any]] = []
    for name in IN_PROCESS_FILES:
        path = os.path.join(repo, name)
        if not os.path.isfile(path):
            continue
        with open(path, "r", encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), filename=path)
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            calls = [called for called in _calls(node) if called in IN_PROCESS_CALLS]
            if not calls:
                continue
            called = set(_calls(node))
            names = {child.id for child in ast.walk(node) if isinstance(child, ast.Name)}
            guard = [name_ for name_ in IN_PROCESS_GUARDS
                     if name_ in called or name_ in names]
            found.append({
                "site": "%s:%s" % (name, node.name),
                "line": node.lineno,
                "sends": sorted(set(calls)),
                "guards": guard,
                "shut": bool(guard),
            })
    return found


def enumeration(repo: str) -> Dict[str, Any]:
    """The count: how many doors, how many shut, which are open, what is unverified."""
    rows = routes(repo)
    doors = [row for row in rows if row["door"]]
    open_doors = [row for row in doors if not row["shut"]]
    outside = scripts(repo)
    inside = in_process(repo)
    inside_open = [row for row in inside if not row["shut"]]
    return {
        "routes": len(rows),
        "doors": len(doors) + len(inside),
        "shut": (len(doors) - len(open_doors) + len(inside) - len(inside_open)),
        "route_doors": len(doors),
        "in_process": inside,
        "in_process_open": inside_open,
        "open": [{"route": row["route"], "function": row["function"],
                  "starts": row["starts"], "line": row["line"]} for row in open_doors],
        "open_count": len(open_doors) + len(inside_open),
        "doors_named": [{"route": row["route"], "starts": row["starts"],
                         "reads": row["reads"]} for row in doors],
        "unverified": outside,
        "unverified_count": len(outside),
    }


# ---------------------------------------------------------------------------
# Every module that makes a network call in the process, and whether a door reaches it.
#
# A door above is a path that starts a step. This is the layer below it: a module that
# opens a connection itself, whether the door called it directly or something else did.
# The two are different questions and the count above answers only the first.
#
# The method, stated so the next reader can check it instead of arguing with it:
#
# * A module "makes a network call" when its own source contains a call to one of the
#   transport names below. That is a read of the code, not a runtime observation.
# * Reachability is import reachability from `app.py`, the deployment's only entry point.
#   It is an over-approximation in one direction (an import does not prove a call) and an
#   under-approximation in the other (a module loaded by name at runtime is invisible).
# * A module is `below_a_gated_door` when its chain from app.py passes through one of the
#   door helpers - the gate is upstream of it. It is `beside_a_door` when app.py reaches
#   it through a route that is not a door, which is a question rather than a finding. It
#   is `not_reachable` only when nothing in app.py or engine/ imports it at all, and that
#   absence is the evidence. Everything else is `untraced`, and the test stays red while
#   any is untraced.
NETWORK_NAMES: Tuple[str, ...] = (
    "requests.get", "requests.post", "requests.put", "requests.delete",
    "requests.request", "requests.head", "requests.patch", "requests.Session",
    "urlopen", "http.fetch", "http.client", "aiohttp", "socket.socket",
    "socket.create_connection", "urllib3",
)
# Fetch functions a module can name without calling: a default it falls back to.
REFERENCE_NAMES: Tuple[str, ...] = ("http.fetch",)
TRANSPORT_MODULES = ("engine/sources/http.py",)
DOOR_MODULES = ("engine.recon", "engine.pipeline", "engine.validation", "engine.runner")


def _module_name(path: str, repo: str) -> str:
    relative = os.path.relpath(path, repo)[:-3]
    return relative.replace(os.sep, ".")


def _engine_files(repo: str) -> List[str]:
    found: List[str] = []
    for base, _dirs, files in os.walk(os.path.join(repo, "engine")):
        for name in sorted(files):
            if name.endswith(".py"):
                found.append(os.path.join(base, name))
    return found


def _references(path: str) -> set:
    """The modules this file imports.

    Imports only, deliberately: an attribute or a local variable with the same name as a
    module is not an edge, and counting it would draw a chain that does not exist. The
    cost is the other direction - a module imported inside a function is still counted,
    because the import statement is what is read, but a module reached by name at
    runtime is invisible here and stays untraced rather than being guessed at.
    """
    with open(path, "r", encoding="utf-8") as handle:
        tree = ast.parse(handle.read(), filename=path)
    named = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            if node.module:
                # `from engine.access import X` names the module by its full path and
                # by its last segment; matching on the first segment alone would miss
                # every submodule import and turn a reachable module into a false
                # "nothing imports it".
                named.add(node.module)
                named.add(node.module.split(".")[-1])
                named.add(node.module.split(".")[0])
            for alias in node.names:
                named.add(alias.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                named.add(alias.name.split(".")[0])
    return named


def network_modules(repo: str) -> List[Dict[str, Any]]:
    """Every module under engine/ that opens a connection itself."""
    rows: List[Dict[str, Any]] = []
    for path in _engine_files(repo):
        if os.path.relpath(path, repo).replace(os.sep, "/") in TRANSPORT_MODULES:
            continue
        with open(path, "r", encoding="utf-8") as handle:
            tree = ast.parse(handle.read(), filename=path)
        calls = sorted({name for name in _calls(tree) if name in NETWORK_NAMES})
        referenced = sorted(set(_references_a_transport(tree)) - set(calls))
        if not calls and not referenced:
            continue
        rows.append({
            "module": _module_name(path, repo),
            "path": os.path.relpath(path, repo).replace(os.sep, "/"),
            "calls": calls or referenced,
            "referenced": referenced,
        })
    return rows


def _chains(repo: str) -> Dict[str, List[str]]:
    """How app.py reaches each engine module, by import, shortest first."""
    app_path = os.path.join(repo, ROUTES_FILE)
    # Every engine module is a node, not only the ones that fetch: a chain from app.py
    # to a fetch site can pass through a module that makes no call of its own, and
    # stopping the graph at the callers would report a reachable module as unreachable.
    names = {_module_name(path, repo): os.path.relpath(path, repo).replace(os.sep, "/")
             for path in _engine_files(repo)}
    edges: Dict[str, set] = {}
    for path in _engine_files(repo) + [app_path]:
        name = "app" if path == app_path else _module_name(path, repo)
        targets = set()
        for reference in _references(path):
            for candidate in names:
                leaf = candidate.split(".")[-1]
                if reference == leaf or reference == candidate:
                    targets.add(candidate)
        edges[name] = targets
    chains: Dict[str, List[str]] = {}
    frontier = [("app", ["app"])]
    seen = set()
    while frontier:
        node, chain = frontier.pop(0)
        for target in sorted(edges.get(node, ())):
            if target in seen:
                continue
            seen.add(target)
            chains[target] = chain + [target]
            frontier.append((target, chain + [target]))
    return chains


# The hosts a module names in its own source. A module that only ever talks to the
# platform's API or the deployment's state store is not sending traffic to a program's
# hosts; a module that names no host at all takes one from its caller, which means it
# can reach a program's host and has to be below a gated door.
PLATFORM_HOSTS = ("api.hackerone.com", "api.intigriti.com", "api.bugcrowd.com",
                  "hackerone.com", "intigriti.com", "bugcrowd.com", "bugcrowd.net",
                  "upstash.io", "localhost", "127.0.0.1")
# Modules whose host comes from the deployment's configuration rather than from a caller:
# the state store's URL is ARSENAL_STATE_URL, so no program can choose it.
CONFIGURED_HOSTS = {
    "engine.access": "its URL is ARSENAL_STATE_URL, the deployment's own state store",
}


# A configured control door is its own category, and the owner's ruling of 25 Dec is
# the reason it is not folded into either of the others: a URL from configuration fixes
# the destination, not the nature of the trust. The queue receives work instructions and
# execution targets, and the ack and the result send evidence outward - that is a control
# plane, not internal data read and write. That engine.access classifies the same service
# as a store, from the app's side, does not settle this side: one service can be a store
# from one door and a control door from another. The record says three things: the
# destination is pinned by configuration and not by a caller; tracing covers the claim,
# the ack and the result; and the reply that comes back is treated as instructions
# requiring verification, not as trusted data.
CONFIGURED_CONTROL_DOORS = {
    "engine.job_queue": (
        "a configured control door - the destination is pinned by configuration and not "
        "by a caller; the claim, the ack and the result are traced; and the reply is "
        "treated as instructions requiring verification, not as trusted data"),
}


def _literal_hosts(path: str) -> List[str]:
    with open(path, "r", encoding="utf-8") as handle:
        tree = ast.parse(handle.read(), filename=path)
    hosts = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            for found in re.findall(r"https?://([A-Za-z0-9.\-]+)", node.value):
                hosts.add(found.lower())
    return sorted(hosts)


def classification(repo: str) -> Dict[str, Any]:
    """Each network-calling module, its chain from app.py, and which of the four it is."""
    chains = _chains(repo)
    rows: List[Dict[str, Any]] = []
    for row in network_modules(repo):
        chain = chains.get(row["module"])
        if chain is None:
            rows.append(dict(row, classification="not_reachable",
                             evidence=("nothing in app.py or engine/ imports this module; "
                                       "the absence of an importer is the evidence"),
                             chain=None, hosts=[]))
            continue
        door = next((name for name in chain if name in DOOR_MODULES), None)
        hosts = _literal_hosts(os.path.join(repo, row["path"]))
        platform_only = (bool(hosts) and all(
            any(host.endswith(known) for known in PLATFORM_HOSTS) for host in hosts)) \
            or row["module"] in CONFIGURED_HOSTS
        if door:
            kind = "below_a_gated_door"
            evidence = ("the chain from app.py passes through %s, which is called after "
                        "the gate" % door)
        elif row["module"] in CONFIGURED_CONTROL_DOORS:
            kind = "configured_control_door"
            evidence = CONFIGURED_CONTROL_DOORS[row["module"]]
        elif platform_only:
            kind = "platform_traffic"
            evidence = (CONFIGURED_HOSTS[row["module"]] if row["module"] in CONFIGURED_HOSTS
                        else "every host it names is the platform's own API: %s"
                        % ", ".join(hosts))
        else:
            kind = "untraced"
            evidence = ("app.py reaches it without passing a door helper, and its host "
                        "comes from its caller: %s"
                        % (", ".join(hosts) if hosts else "no literal host in the module"))
        rows.append(dict(row, classification=kind, evidence=evidence, chain=chain,
                         hosts=hosts))
    return {
        "modules": rows,
        "count": len(rows),
        "below_a_gated_door": sum(1 for row in rows
                                  if row["classification"] == "below_a_gated_door"),
        "beside_a_door": [row["module"] for row in rows
                          if row["classification"] == "untraced"],
        "platform_traffic": [row["module"] for row in rows
                             if row["classification"] == "platform_traffic"],
        "configured_control_door": [row["module"] for row in rows
                                    if row["classification"] == "configured_control_door"],
        "not_reachable": [row["module"] for row in rows
                          if row["classification"] == "not_reachable"],
        "untraced": [row["module"] for row in rows
                     if row["classification"] not in
                     ("below_a_gated_door", "platform_traffic", "not_reachable",
                      "configured_control_door")],
    }
