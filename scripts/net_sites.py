#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Find code that opens its own connection, so the guard is not the only route.

engine.net_guard patches http.client for the child a run starts, which covers
every tool that goes through engine.runner. It does not cover a module that
imports its own client: that connection is made by this process, not by a tool.
So each such module has to be named here, and naming one is a decision someone
made on purpose.

    python scripts/net_sites.py            # the modules that need a decision
    python scripts/net_sites.py --check    # exit 1 when one is unlisted
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SEARCH_DIRS = ("engine", "scripts", "data/scripts")
SEARCH_FILES = ("app.py",)
CLIENT_IMPORT_RE = re.compile(
    r"^\s*(?:import|from)\s+(socket|requests|urllib3|aiohttp|http\.client|httpx)\b",
    re.M,
)

# Every module that opens a connection, and why it may.
LISTED = {
    "engine/net_guard.py": "the guard: it is the check",
    "engine/program_headers.py": "the header bootstrap: patches the client",
    "engine/hackerone_header.py": "the HackerOne header bootstrap, same patch",
    "engine/runner.py": "starts the child that runs a tool",
    "engine/validation.py": "re-issues a finding's request, under the headers",
    "engine/authorization.py": "the owner/other probes, under the same headers",
    "engine/access.py": "the platform API client",
    # The worker queue's Redis backend speaks to the state store, not to a program
    # host: it carries a job id and a tool name, never a target.
    "engine/job_queue.py": "the state store the queue lives in, not a program host",
    "engine/hackerone_api.py": "the platform API client, not a program host",
    "engine/intigriti_api.py": "the platform API client, not a program host",
    "engine/bugcrowd_api.py": "the platform API client, not a program host",
    "engine/controls.py": "the local control server the tests run against",
    "scripts/sync_scope.py": "operator script, run by hand with its credentials",
    "scripts/bundle_pull.py": "operator script, run by hand with its credentials",
    "scripts/dns_control.py": "operator script, run by hand",
    "scripts/inventory_scan.py": "the inventory pass, frozen to this machine only",
    "scripts/serve_scan.py": "operator script, run by hand",
    "app.py": "the server: it routes, the runner runs",
}

# These open their own connection in the app's process, which is not the child
# the guard patches. They are recorded rather than blessed: the guard does not
# cover them yet, and the test fails if the list grows. Each needs the guard
# installed in-process, or to be routed through the runner.
KNOWN_UNGUARDED = {
    "engine/credential_check.py": "in-process scanner",
    "engine/exposure.py": "in-process scanner",
    "engine/hackerone_submit.py": "submits a report to the platform API",
    "engine/redirects.py": "in-process scanner",
    "engine/replay.py": "in-process replay",
    "engine/observation/loop.py": "the observation loop: one read-only request the caller authorised",
    "engine/surface.py": "in-process scanner",
    "engine/takeover.py": "in-process scanner",
    "engine/sources/archive.py": "discovery source",
    "engine/sources/endpoints.py": "discovery source",
    "engine/sources/http.py": "discovery source",
    "scripts/investigate.py": "operator script",
    "scripts/snmp_control.py": "operator control script",
    "scripts/tls_control.py": "operator control script",
    "scripts/tunnel_control.py": "operator control script",
    "scripts/verify_tools.py": "operator script",
}


def _iter_files(root):
    for name in SEARCH_FILES:
        path = os.path.join(root, name)
        if os.path.isfile(path):
            yield path
    for directory in SEARCH_DIRS:
        base = os.path.join(root, directory)
        for current, _dirs, files in os.walk(base):
            for name in sorted(files):
                if name.endswith(".py"):
                    yield os.path.join(current, name)


def find_sites(root=BASE_DIR):
    """Every file that imports a client, as (relative path, modules)."""
    found = []
    for path in _iter_files(root):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as stream:
                text = stream.read()
        except OSError:
            continue
        modules = sorted(set(CLIENT_IMPORT_RE.findall(text)))
        if modules:
            found.append((os.path.relpath(path, root).replace(os.sep, "/"), modules))
    return found


DECISIONS_PATH = os.path.join(BASE_DIR, "config", "net_sites_decisions.json")


def load_decisions(path=None):
    """The decision rows, one per module that opens its own connection."""
    target = path or DECISIONS_PATH
    try:
        with open(target, "r", encoding="utf-8") as stream:
            document = json.load(stream)
    except (OSError, ValueError):
        return []
    rows = document.get("decisions") if isinstance(document, dict) else document
    return [row for row in (rows or []) if isinstance(row, dict) and row.get("module")]


def undecided(root=BASE_DIR, decisions=None):
    """Names in KNOWN_UNGUARDED with no decision row: the list cannot grow quietly.

    A module that opens its own connection and is added to KNOWN_UNGUARDED in the
    same commit would otherwise be permitted by the commit that needs it. This is
    what makes the list a snapshot and not a permission.
    """
    rows = load_decisions() if decisions is None else decisions
    decided = {str(row.get("module")) for row in rows}
    return sorted(name for name in KNOWN_UNGUARDED if name not in decided)


def unlisted(root=BASE_DIR):
    """The sites nobody has made a decision about yet."""
    known = set(LISTED) | set(KNOWN_UNGUARDED)
    return [(path, modules) for path, modules in find_sites(root)
            if path not in known and not path.startswith("data/scripts/")]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true",
                        help="exit 1 when a module opens a connection and is not listed")
    parser.add_argument("--root", default=BASE_DIR)
    args = parser.parse_args(argv)
    for name in undecided(args.root):
        print("%s: opens a connection and has no decision row" % name)
    pending = unlisted(args.root)
    for path, modules in pending:
        print("%s: %s" % (path, ", ".join(modules)))
    if args.check and (pending or undecided(args.root)):
        print("\n%d module(s) open a connection and are not listed in "
              "scripts/net_sites.py: name each with the reason it may, or route it "
              "through the runner." % len(pending), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
