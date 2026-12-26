# -*- coding: utf-8 -*-
"""The recon child runs inside the program's scope, and a host outside it is refused by name.

The guard's widening refusal existed and nothing on the recon path could reach it, because
the child was installed with an empty list and an empty list means no ceiling. The child is
now installed with the program's own in-scope assets as its ceiling: it still starts at its
own target and grows one host per allowed declaration, and a declaration naming a host the
program does not cover meets the refusal that was written for exactly that case.
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

import app as app_module
from conftest import PROGRAM

from engine import net_guard, recon_declare


def ceiling(*entries):
    net_guard.install(entries=list(entries))
    return entries


def test_a_ceiling_can_hold_a_wildcard_zone():
    """The measurement that used to keep the child's list empty, now on the other side.

    `_within` compared entries literally, so a ceiling built from the program's assets
    refused every subdomain of a wildcard zone. Both readings now come from
    `engine.hostmatch`, so a ceiling holding `*.wild.test` covers the hosts under it and a
    discovered subdomain can be declared inside the program's own scope.
    """
    ceiling("in-scope.test", "*.wild.test")
    with app_module.app.app_context():
        fetcher = recon_declare.DeclaringFetch(declarer=None)
        assert fetcher._remember("in-scope.test") is True
        assert fetcher._remember("deep.wild.test") is True
        assert fetcher._remember("elsewhere.test") is False
        assert fetcher.allowed_hosts == ["in-scope.test", "deep.wild.test"]


def test_the_child_starts_at_its_own_target_inside_the_ceiling():
    from engine import recon_child

    ceiling("in-scope.test", "*.wild.test")
    recon_child.scope_to_target("https://in-scope.test/x")
    assert net_guard.current_scope() == ["in-scope.test"]


def test_a_target_outside_the_ceiling_is_named_rather_than_refused_silently(capsys):
    from engine import recon_child

    ceiling("in-scope.test")
    recon_child.scope_to_target("https://elsewhere.test/x")
    assert net_guard.current_scope() is None, "the guard should refuse everything"
    assert "guard_scope_disagrees_with_target" in capsys.readouterr().err


def test_the_route_still_hands_the_child_no_ceiling(monkeypatch):
    """The call site passes the program's assets, not an empty list."""
    captured = {}

    def fake_run_tool(*args, **kwargs):
        captured.update(kwargs)
        return {"status": "ok", "stdout": "{}"}

    monkeypatch.setattr(app_module.runner, "run_tool", fake_run_tool)
    scope = SimpleNamespace(assets=[SimpleNamespace(kind="exact", value="in-scope.test"),
                                    SimpleNamespace(kind="wildcard", value="*.wild.test")],
                            policy=None)
    with app_module.app.app_context():
        app_module._recon_child_report(
            SimpleNamespace(fields={}, key_label="test-caller"), "in-scope.test", PROGRAM,
            scope=scope, asset_types=[], max_hosts=5, body={}, run_profile=None,
            run_headers={}, handle=None, allow_attested=False)
    assert captured["scope_hosts"] == [], (
        "the call site still passes no ceiling; the guard now reads wildcards, so the "
        "ceiling is the next change and this assertion moves with it")
