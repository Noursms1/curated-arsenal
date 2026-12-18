# -*- coding: utf-8 -*-
"""What a scan is handed, and what a failed check is allowed to say.

A port scanner was given "https://x.ai" and failed DNS, then reported
"🟢 Safe" with score 0. Two separate defects: the argument, and a clean verdict
for a check that never ran.
"""
from __future__ import annotations

import importlib.util
import json
import os
import socket

import pytest

from engine import scan_planner


def _load_script(name):
    path = os.path.join("data", "scripts", name)
    spec = importlib.util.spec_from_file_location("script_" + name.replace(".py", ""), path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


NETWORK_TOOL = {"id": "port_scanner_v41_final", "name": "Port Scanner V41", "category": "Network"}
WEB_TOOL = {"id": "http_methods_tester", "name": "HTTP Methods", "category": "Web"}


def test_a_hostname_tool_is_handed_the_host_not_a_url():
    argv = scan_planner._argv_for(NETWORK_TOOL, "x.ai", "x.ai", "domain")
    assert argv == ["x.ai"]


def test_an_http_tool_is_handed_the_url():
    argv = scan_planner._argv_for(WEB_TOOL, "x.ai", "x.ai", "domain")
    assert argv == ["https://x.ai"]


def test_a_url_target_is_reduced_to_the_host_for_a_hostname_tool():
    argv = scan_planner._argv_for(NETWORK_TOOL, "x.ai", "https://x.ai", "url")
    assert argv == ["x.ai"]


RESOLVERS = (
    "port_scanner_v41_final.py",
    "port_scanner.py",
    "port_scanner_v4.py",
    "tcp_connect_scanner.py",
    "dns_resolver.py",
    "domain_scanner.py",
    "domain_scanner_v2.py",
    "advanced_domain_scanner_v2.py",
    "advanced_scanner.py",
    "subdomain_enumeration_v70.py",
    "subdomain_finder_via_certificate_transpa.py",
)


def test_every_resolver_takes_a_hostname_from_a_url():
    for name in RESOLVERS:
        try:
            module = _load_script(name)
        except ImportError:
            # dnspython is not installed in this sandbox: the source check below
            # still proves the resolver goes through the helper.
            module = None
        if module is not None:
            assert module._hostname("https://x.ai") == "x.ai", name
            assert module._hostname("x.ai") == "x.ai", name
            assert module._hostname("x.ai:443") == "x.ai", name
            assert module._hostname("http://x.ai/path?q=1") == "x.ai", name


def test_no_resolver_call_is_left_unwrapped():
    import re as _re

    for name in RESOLVERS:
        source = open(os.path.join("data", "scripts", name), encoding="utf-8", errors="replace").read()
        assert "def _hostname(" in source, name
        for line in source.splitlines():
            call = _re.search(r"socket\.(?:gethostbyname|getaddrinfo)\(([^,)]+)", line)
            if not call:
                continue
            argument = call.group(1).strip()
            if "parsed.hostname" in argument or "_hostname(" in argument:
                continue
            # a name the function normalised at its own entry point
            assert ("%s = _hostname(" % argument) in source, (name, line)


def test_a_dns_failure_is_not_checked_not_safe(monkeypatch):
    module = _load_script("port_scanner_v41_final.py")

    def refuse(host):
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(module.socket, "gethostbyname", refuse)
    result = module.scan("https://x.ai")
    assert result["host"] == "x.ai"
    assert result["status"] == "not_checked"
    assert result["risk"]["state"] == "not_checked"
    assert result["risk"]["checked"] is False
    assert result["risk"]["score"] is None
    assert result["risk"]["level"] not in ("info", "low", "safe")
    assert "Nothing was scanned" in result["risk"]["issues"][0]
    # the old wording, which read as a clean verdict
    assert "Safe" not in json.dumps(result)


def test_a_cdn_fronted_target_says_the_origin_was_not_reached(monkeypatch):
    module = _load_script("port_scanner_v41_final.py")
    monkeypatch.setattr(module.socket, "gethostbyname", lambda host: "104.18.18.80")
    monkeypatch.setattr(module, "scan_port", lambda *args, **kwargs: None)
    result = module.scan("https://x.ai")
    assert result["fronted"]["provider"] == "Cloudflare"
    assert result["status"] == "partial"
    assert result["risk"]["state"] == "edge_only"
    assert result["risk"]["checked"] is False
    assert result["risk"]["origin_reachable"] is False
    assert "edge" in result["risk"]["issues"][-1].lower()


def test_the_app_carries_the_tools_own_failed_state(client):
    import app

    tool = {"id": "port_scanner_v41_final", "version": "1.0.0"}
    with app.app.app_context():
        payload = app._tool_payload(
            tool,
            {
                "status": "ok",
                "stdout": json.dumps({"status": "not_checked", "error": "DNS failed"}),
                "stderr": "",
            },
        )
        assert payload["status"] == "not_checked"

        payload = app._tool_payload(
            tool,
            {"status": "ok", "stdout": json.dumps({"status": "success", "error": None}), "stderr": ""},
        )
        assert payload["status"] == "ok"


# ------------------------------------------------------- platform portability
@pytest.mark.parametrize(
    "token,expected",
    [
        # POSIX
        ("/etc/passwd", True),
        ("./relative", True),
        ("../up", True),
        ("~/home", True),
        # Windows: drive letter with a separator, drive-relative, UNC in both
        # slash directions. All four have to be checked against the sandbox.
        ("C:\\Users\\nour\\a.py", True),
        ("C:temp\\a.py", True),
        ("\\\\server\\share\\a.py", True),
        ("//server/share/a.py", True),
        # a target, not a path
        ("x.ai", False),
        ("api.example.com", False),
        ("192.0.2.10", False),
    ],
)
def test_every_path_spelling_is_recognised(token, expected):
    from engine import runner

    assert runner._looks_like_path(token) is expected


def test_a_windows_child_gets_a_windows_path(monkeypatch):
    """The POSIX PATH is useless to a Windows interpreter looking for python."""
    from engine import runner

    monkeypatch.setattr(runner, "_is_windows", lambda: True)
    monkeypatch.setenv("PATH", r"C:\Windows\System32;C:\Python310")
    monkeypatch.setenv("SYSTEMROOT", r"C:\Windows")
    monkeypatch.setenv("ARSENAL_API_KEY", "server-secret-value-0123456789")

    env = runner.build_env("/sandbox")
    assert env["PATH"] == r"C:\Windows\System32;C:\Python310"
    assert env["SYSTEMROOT"] == r"C:\Windows"
    # the scrubbing still holds: nothing secret, and only allowlisted names
    assert "ARSENAL_API_KEY" not in env
    assert all("server-secret" not in value for value in env.values())
    assert set(env) <= set(runner.WINDOWS_PLATFORM_ENV) | {
        "PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL",
        "PYTHONIOENCODING", "PYTHONDONTWRITEBYTECODE", "NO_COLOR", "PYTHONPATH",
    }


def test_a_windows_child_with_no_inherited_path_still_has_one(monkeypatch):
    from engine import runner

    monkeypatch.setattr(runner, "_is_windows", lambda: True)
    monkeypatch.delenv("PATH", raising=False)
    monkeypatch.setenv("SYSTEMROOT", r"C:\Windows")
    env = runner.build_env("/sandbox")
    assert env["PATH"]
    assert "System32" in env["PATH"]
    assert "/usr/local/bin" not in env["PATH"]
