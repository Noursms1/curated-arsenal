# -*- coding: utf-8 -*-
"""The two inventories: the network sites and the entrypoints, and what each one claims.

The fixtures here are source strings, not files in the tree: a test that pointed the scanner
at `app.py` would start failing when somebody added a route, which is a change in the tree
rather than a defect in the scanner. The currency tests at the bottom are the other half:
they read the committed documents and fail when one no longer matches the code.
"""
from __future__ import annotations

import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "scripts"))

import tree_inventory as inventory  # noqa: E402


def _sites(source, rel="fixture.py"):
    return inventory.scan_source(rel, source)


# ------------------------------------------------------- the network patterns
def test_an_import_alias_is_caught():
    source = (
        "from urllib.request import urlopen as grab\n"
        "def fetch(url):\n"
        "    return grab(url)\n"
    )
    sites = _sites(source)
    assert [site["call"] for site in sites] == ["urllib.request.urlopen"]
    assert sites[0]["function"] == "fetch"
    assert sites[0]["kind"] == "call"


def test_a_module_alias_is_caught():
    source = (
        "import urllib.request as u\n"
        "import requests as r\n"
        "def go(url):\n"
        "    r.get(url)\n"
        "    u.urlopen(url)\n"
    )
    calls = sorted(site["call"] for site in _sites(source))
    assert calls == ["requests.get", "urllib.request.urlopen"]


def test_a_constructor_is_not_a_call():
    source = (
        "import urllib.request\n"
        "def fetch(url):\n"
        "    request = urllib.request.Request(url)\n"
        "    return urllib.request.urlopen(request)\n"
    )
    kinds = {site["call"]: site["kind"] for site in _sites(source)}
    assert kinds["urllib.request.Request"] == "constructor"
    assert kinds["urllib.request.urlopen"] == "call"


def test_a_server_bind_is_not_a_client_connect():
    source = (
        "import socket\n"
        "def serve():\n"
        "    listener = socket.socket()\n"
        "    listener.bind(('127.0.0.1', 0))\n"
        "def reach(host, port):\n"
        "    client = socket.socket()\n"
        "    client.connect((host, port))\n"
    )
    roles = {(site["function"], site["role"]) for site in _sites(source)}
    assert ("serve", "server bind") in roles
    assert ("reach", "client") in roles


def test_a_datagram_socket_is_udp_and_a_refused_connect_is_a_probe():
    source = (
        "import socket\n"
        "def send_datagram():\n"
        "    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)\n"
        "    sock.sendto(b'x', ('127.0.0.1', 9))\n"
        "def probe(host, port):\n"
        "    sock = socket.socket()\n"
        "    sock.connect_ex((host, port))\n"
    )
    roles = {site["function"]: site["role"] for site in _sites(source)}
    assert roles["send_datagram"] == "udp"
    assert roles["probe"] == "probe"


def test_a_comment_a_docstring_or_a_string_is_not_a_site():
    source = (
        '"""This module calls requests.get(url) and urllib.request.urlopen(url)."""\n'
        "# requests.post(url) is not called here either\n"
        "NOTE = 'httpx.get(url)'\n"
        "def nothing():\n"
        "    return None\n"
    )
    assert _sites(source) == []


def test_a_site_repeated_in_one_function_gets_two_occurrences():
    source = (
        "import requests\n"
        "def twice(url):\n"
        "    requests.get(url)\n"
        "    requests.get(url)\n"
    )
    sites = _sites(source)
    assert [site["occurrence"] for site in sites] == [1, 2]


def test_a_method_on_a_session_object_is_a_site_of_that_library():
    source = (
        "import requests\n"
        "def go(url):\n"
        "    session = requests.Session()\n"
        "    session.get(url)\n"
    )
    calls = [site["call"] for site in _sites(source)]
    assert "session.get (requests.Session)" in calls
    assert all(site["library"] == "requests" for site in _sites(source))


# ------------------------------------------------------------- the registry
def _row(file="fixture.py", function="go", call="requests.get", occurrence=1,
         destination="tool_target", guard="tool_child_guard"):
    return {"file": file, "function": function, "call": call, "occurrence": occurrence,
            "kind": "call", "role": "client", "destination": destination, "guard": guard}


def _registry(*rows, contracts=None):
    return {"version": 1, "contracts": contracts or {"tool_child_guard": {"condition": "x"}},
            "sites": list(rows)}


def test_an_unregistered_site_fails_and_a_registered_one_passes():
    source = (
        "import requests\n"
        "def go(url):\n"
        "    requests.get(url)\n"
    )
    sites = _sites(source)
    assert inventory.registry_problems(sites, _registry())["unregistered"]
    registered = inventory.registry_problems(sites, _registry(_row()))
    assert not any(registered.values())


def test_a_registry_row_with_no_site_is_reported_stale():
    problems = inventory.registry_problems([], _registry(_row()))
    assert problems["stale"]


def test_a_row_outside_the_closed_sets_is_reported():
    sites = _sites("import requests\ndef go(url):\n    requests.get(url)\n")
    bad_destination = _registry(_row(destination="somewhere_new"))
    assert inventory.registry_problems(sites, bad_destination)["stale"]
    bad_guard = _registry(_row(guard="trust_me"))
    assert inventory.registry_problems(sites, bad_guard)["stale"]


def test_a_none_stated_row_without_a_note_is_reported():
    sites = _sites("import requests\ndef go(url):\n    requests.get(url)\n")
    problems = inventory.registry_problems(sites, _registry(_row(guard="none_stated")))
    assert any("no note" in str(row.get("why")) for row in problems["stale"])


def test_the_registry_measures_the_tree_and_not_the_moment():
    """Two named fields, because `measured_at` was neither a time nor a commit."""
    registry = inventory.load_registry()
    assert "measured_at" not in registry
    assert registry.get("base_commit") == "7d59894be4dd945c38884283ba4f10688b2c8c38"
    assert registry.get("measured_python_tree_hash")
    assert inventory.hash_problem(registry) is None


def test_a_hash_from_an_older_tree_is_stale():
    """A fixture carrying an old hash fails, so the field is a measurement and not a note."""
    registry = dict(inventory.load_registry())
    registry["measured_python_tree_hash"] = "0000000000000000"
    problem = inventory.hash_problem(registry)
    assert problem and "stale" in problem
    assert "0000000000000000" in problem


def test_the_hash_moves_when_the_python_files_move():
    """The check that cannot fail is the check that proves nothing."""
    one = inventory.python_tree_hash(["app.py"])
    two = inventory.python_tree_hash(["app.py", "scripts/tree_inventory.py"])
    assert one != two
    assert len(one) == 16 and all(c in "0123456789abcdef" for c in one)


def test_a_row_registered_twice_is_reported():
    sites = _sites("import requests\ndef go(url):\n    requests.get(url)\n")
    problems = inventory.registry_problems(sites, _registry(_row(), _row()))
    assert problems["duplicates"]


# ------------------------------------------------------------ the entrypoints
def test_a_route_is_an_entrypoint():
    source = (
        "@app.route('/x')\n"
        "def page():\n"
        "    return ''\n"
        "@app.get('/api/y')\n"
        "def api_y():\n"
        "    return ''\n"
    )
    rows = inventory.routes_from_source(source)
    assert [row["qualified"] for row in rows] == ["app.page", "app.api_y"]
    assert all(row["kind"] == "http route" for row in rows)


def test_a_main_guard_is_an_entrypoint_and_an_importable_module_is_not():
    guarded = "def main():\n    return 0\nif __name__ == '__main__':\n    raise SystemExit(main())\n"
    plain = "def helper():\n    return 0\n"
    row = inventory.cli_row_from_source("scripts/x.py", guarded)
    assert row and row["qualified"] == "scripts.x.__main__"
    assert "main" in row["detail"]
    assert inventory.cli_row_from_source("scripts/y.py", plain) is None


def test_module_level_execution_without_a_guard_is_reported_and_a_guarded_import_is_not():
    runs = "import os\nprint('hello')\n"
    guarded_import = "try:\n    import ujson\nexcept ImportError:\n    ujson = None\n"
    assert inventory.top_level_from_source("engine/x.py", runs)
    assert inventory.top_level_from_source("engine/y.py", guarded_import) is None


def test_tests_are_outside_the_top_level_section():
    assert inventory.top_level_from_source("tests/test_x.py", "print('hi')\n") is None


# ------------------------------------------------------- the committed documents
def test_the_walk_is_the_tracked_set():
    """The denominator is what git tracks, so it cannot drift into a hand-picked list."""
    try:
        listing = subprocess.check_output(["git", "-C", ROOT, "ls-files", "*.py"], text=True)
    except (OSError, subprocess.CalledProcessError):
        pytest.skip("git is not available here")
    tracked = {line for line in listing.splitlines() if line.strip()}
    walked = set(inventory.walked_files())
    assert walked == tracked, "untracked or missing: %s" % sorted(walked ^ tracked)


def test_every_site_in_the_tree_is_registered_and_every_row_names_a_site():
    problems = inventory.registry_problems(inventory.scan_network_sites(),
                                           inventory.load_registry())
    assert not any(problems.values()), problems


def test_every_contract_guard_has_a_contract():
    registry = inventory.load_registry()
    contracts = set(registry.get("contracts") or {})
    used = {row.get("guard") for row in registry.get("sites") or []}
    assert used - set(inventory.GUARD_STATES) <= contracts, (
        "a guard named a contract that does not exist")


def test_the_two_documents_are_current():
    assert inventory.main(["network", "--check"]) == 0
    assert inventory.main(["entrypoints", "--check"]) == 0


def test_the_two_denominators_are_never_summed():
    """Neither document may state a total that adds the two populations together.

    The check is on the sentence a summing document would carry, not on the bare
    number. A digit string collides with a line reference: `engine/hackerone_api.py:644`
    is a real row in the network table, and once the entrypoint population is 358 the
    sum is 644, so a bare-number check fails on a coincidence and says nothing about
    the rule it is supposed to keep.
    """
    network = open(os.path.join(ROOT, "docs", "NETWORK-SITES.md"), encoding="utf-8").read()
    entries = open(os.path.join(ROOT, "docs", "ENTRYPOINTS.md"), encoding="utf-8").read()
    assert "Denominator: syntactic network API sites" in network
    assert "Denominator: E1+E2" in entries
    sites = len(inventory.scan_network_sites())
    entrypoints = len(inventory.scan_entrypoints()["rows"])
    total = sites + entrypoints
    summed = [
        "%d site(s) and %d entrypoint(s)" % (sites, entrypoints),
        "%d entrypoint(s) and %d site(s)" % (entrypoints, sites),
        "%d sites and %d entrypoints" % (sites, entrypoints),
        "%d entrypoints and %d sites" % (entrypoints, sites),
        "%d site(s) and entrypoint(s)" % total,
        "%d entrypoints and sites" % total,
        "total of %d" % total,
        "%d in total" % total,
        "%d together" % total,
    ]
    for document, name in ((network, "docs/NETWORK-SITES.md"),
                           (entries, "docs/ENTRYPOINTS.md")):
        lowered = document.lower()
        for sentence in summed:
            assert sentence.lower() not in lowered, (
                "%s states a total that adds the two populations together: %r"
                % (name, sentence))
        for line in document.splitlines():
            if "site" in line.lower() and "entrypoint" in line.lower():
                assert str(total) not in line, (
                    "%s adds the two populations together on one line: %r"
                    % (name, line.strip()))
