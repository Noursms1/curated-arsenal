# -*- coding: utf-8 -*-
"""The static check: no module opens its own connection without a decision.

engine.net_guard patches the client inside the child a run starts. A module that
imports requests or socket in the app's process is outside that patch, so it has
to be named on purpose. This is the test that makes the naming mandatory, and
the one that fails when a new file quietly opens its own route to the network.
"""
from __future__ import annotations

import importlib.util
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(BASE_DIR, "scripts", "net_sites.py")


def _module():
    spec = importlib.util.spec_from_file_location("net_sites", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_tree_has_no_connection_site_nobody_decided_about():
    net_sites = _module()
    pending = net_sites.unlisted(BASE_DIR)
    assert pending == [], (
        "these modules open their own connection and are not in "
        "scripts/net_sites.py: %r" % (pending,))


def test_it_fires_on_a_file_that_opens_its_own_connection(tmp_path):
    """The check that cannot fail is the check that proves nothing."""
    net_sites = _module()
    engine = tmp_path / "engine"
    engine.mkdir()
    (engine / "quiet_scanner.py").write_text(
        "import requests\n\n\ndef scan(url):\n    return requests.get(url)\n",
        encoding="utf-8",
    )
    pending = net_sites.unlisted(str(tmp_path))
    assert [path for path, _modules in pending] == ["engine/quiet_scanner.py"]
    assert pending[0][1] == ["requests"]


def test_a_tool_under_data_scripts_is_not_listed_one_by_one(tmp_path):
    """A tool is the runner's child and takes the guard, so it is not a site."""
    net_sites = _module()
    scripts = tmp_path / "data" / "scripts"
    scripts.mkdir(parents=True)
    (scripts / "a_tool.py").write_text("import urllib.request\n", encoding="utf-8")
    assert net_sites.unlisted(str(tmp_path)) == []


def test_the_known_unguarded_list_is_a_snapshot():
    """Recorded, not blessed: this list may shrink, never grow unnoticed."""
    net_sites = _module()
    assert set(net_sites.KNOWN_UNGUARDED) == {
        "engine/credential_check.py",
        "engine/exposure.py",
        "engine/hackerone_submit.py",
        "engine/redirects.py",
        "engine/replay.py",
        "engine/surface.py",
        "engine/takeover.py",
        "engine/sources/archive.py",
        "engine/sources/endpoints.py",
        "engine/sources/http.py",
        "scripts/investigate.py",
        "scripts/snmp_control.py",
        "scripts/tls_control.py",
        "scripts/tunnel_control.py",
        "scripts/verify_tools.py",
    }
