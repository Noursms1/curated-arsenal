# -*- coding: utf-8 -*-
"""The deep-link map, checked against a manifest and a DEX this repository wrote.

The sample is built in `tests/apk_pair_fixtures.py`: the manifest is text the
builder wrote, the DEX is `re_fixtures.build_dex` with the strings the builder
listed. So the links, the components that receive them, the export states, the
guards, the query keys and the values are all known before the tool runs, and
the test asserts each set rather than asserting that the tool printed something.

Three things make the assertions worth something:

  * the same package built with no `<data>` element must report no links, so a
    tool that reports a link for every activity cannot pass both;
  * a link on a component behind a permission must be reported guarded and not
    reachable, which is the difference between "declared" and "drivable";
  * the routing values must be the literals the builder put in the DEX - and a
    value the builder did not write must not appear.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))

import apk_pair_fixtures as pair  # noqa: E402
from engine import runner  # noqa: E402

SCRIPT = os.path.join(BASE_DIR, "data", "scripts", "apk_deeplink_map.py")


def sandbox() -> Path:
    return Path(runner.work_dir())


def sample(blob, name):
    path = sandbox() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(blob)
    return path


def run(*args):
    return runner.run_tool(SCRIPT, [str(a) for a in args], timeout=120)


def document(result):
    assert result["exit_code"] == 0, result["stderr"]
    body = json.loads(result["stdout"])
    assert body["status"] == "completed", body
    return body


def link_for(body, uri):
    for link in body["results"]["links"]:
        if link["uri"] == uri:
            return link
    raise AssertionError("no link %r in %s" % (uri, [item["uri"] for item in body["results"]["links"]]))


def test_every_declared_link_is_mapped():
    body = document(run("--apk", sample(pair.pair_v2(), "pair-v2.apk"), "--json"))
    uris = sorted(link["uri"] for link in body["results"]["links"])
    assert uris == ["@0x7f010001://open", "https://example.test/pay*", "pair://open", "pair://open/promo*"]
    assert body["results"]["counts"]["links"] == 4
    assert body["results"]["counts"]["schemes"] == 3
    assert body["results"]["package"] == pair.PACKAGE


def test_the_handler_and_its_guard_are_reported():
    body = document(run("--apk", sample(pair.pair_v2(), "pair-v2.apk"), "--json"))
    link = link_for(body, "pair://open")
    assert link["component"] == "com.example.pair.DeepLinkActivity"
    assert link["kind"] == "activity"
    assert link["exported"] is True
    assert link["exported_basis"] == "explicit"
    assert link["permission"] is None
    assert link["guarded"] is False
    assert link["reachable"] is True
    assert link["browsable"] is True
    assert "android.intent.action.VIEW" in link["actions"]

    https = link_for(body, "https://example.test/pay*")
    assert https["scheme"] == "https"
    assert https["host"] == "example.test"
    assert https["path_prefix"] == "/pay"
    assert https["auto_verify"] is True


def test_a_scheme_written_as_a_resource_reference_keeps_the_link():
    """Grab declares its own scheme as `@0x7f120501`; dropping it dropped `grab://`."""
    body = document(run("--apk", sample(pair.pair_v2(), "pair-v2.apk"), "--json"))
    link = link_for(body, "@0x7f010001://open")
    assert link["unresolved"] == ["scheme"]
    assert link["scheme_unresolved"] is True
    assert link["host"] == "open"
    assert link["component"] == "com.example.pair.RefLinkActivity"
    # The host is declared, so the routing the DEX builds for that host is still found.
    assert link["routing"]["schemes_seen"] == ["pair"]
    assert "pair://open?screenType=PAYMENTHISTORY" in link["routing"]["templates"]


def test_a_link_behind_a_permission_is_not_reachable():
    """The same declaration on a guarded component is declared but not drivable."""
    body = document(run("--apk", sample(pair.pair_v1(), "pair-v1.apk"), "--json"))
    link = link_for(body, "pair://open")
    assert link["component"] == "com.example.pair.DeepLinkActivity"
    assert link["exported"] is False
    assert link["reachable"] is False
    assert body["results"]["counts"]["reachable"] == 0
    assert body["findings"] == []


def test_routing_strings_are_the_ones_in_the_dex():
    body = document(run("--apk", sample(pair.pair_v2(), "pair-v2.apk"), "--json"))
    routing = link_for(body, "pair://open")["routing"]
    assert "pair://open?screenType=PAYMENTHISTORY" in routing["templates"]
    keys = routing["keys"]
    assert sorted(keys) == ["bookingCode", "screenType"]
    assert keys["screenType"]["assigned_values"] == ["ALLSUBSCRIPTIONS", "HELPCENTER", "PAYMENTHISTORY"]
    assert keys["bookingCode"]["value_supplied_by_caller"] is True
    screens = {item["value"]: item["class"] for item in routing["screens"]}
    assert screens["PAYMENTHISTORY"] == "Lcom/example/pair/PaymentHistoryActivity;"
    assert screens["HELPCENTER"] == "Lcom/example/pair/HelpCenterActivity;"
    # A value nobody wrote must not appear, and an upper-case literal the links
    # do not assign is a candidate rather than an assigned value.
    assert "ALLSUBSCRIPTIONS" not in screens
    assert routing["candidates"] == ["EXPRESS"]


def test_a_package_with_no_deep_links_reports_none():
    body = document(run("--apk", sample(pair.no_deeplinks(), "plain.apk"), "--json"))
    assert body["results"]["links"] == []
    assert body["results"]["counts"]["links"] == 0
    assert body["results"]["counts"]["schemes"] == 0
    assert body["findings"] == []
    assert "no deep links declared" in body["summary"]


def test_a_non_local_target_is_refused():
    result = run("--apk", "https://example.test/app.apk", "--json")
    assert result["exit_code"] == 2
    body = json.loads(result["stdout"])
    assert body["status"] == "refused"
    assert body["refusal"]["class"] == "not_a_local_file"


def test_a_file_that_is_not_an_apk_is_refused():
    path = sandbox() / "not-an.apk"
    path.write_bytes(b"this is not a zip")
    result = run("--apk", path, "--json")
    assert result["exit_code"] == 2
    assert json.loads(result["stdout"])["refusal"]["class"] == "not_an_apk"
