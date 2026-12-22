# -*- coding: utf-8 -*-
"""The version diff, checked against two builds this repository wrote.

`tests/apk_pair_fixtures.py` writes both builds: v1 has the deep-link activity
exported=false and no native library, v2 has it exported, adds a second link on
a path prefix, adds an exported activity with an https link, a permission, a
library and targetSdk 34. So the answer is known before the tool runs.

The cases that matter, each one a way a diff can be plausible and wrong:

  * the first run against an empty store must record a baseline and say there is
    nothing to compare, rather than reporting a clean diff against nothing;
  * the second run must name the component that became reachable, and it must be
    the top-ranked signal - a diff that buries it under a permission change has
    failed at the only thing this tool is for;
  * the reverse direction must report the component as no longer reachable;
  * the same build twice must be empty, so a tool that reports every component
    as changed cannot pass the other cases;
  * a different signing identity must be reported as a change, tested at the
    record level because signing a fixture package needs a key this control does
    not have.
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
sys.path.insert(0, os.path.join(BASE_DIR, "data", "scripts"))

import apk_pair_fixtures as pair  # noqa: E402
from engine import runner  # noqa: E402

SCRIPT = os.path.join(BASE_DIR, "data", "scripts", "apk_version_diff.py")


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


@pytest.fixture()
def builds():
    return sample(pair.pair_v1(), "pair-v1.apk"), sample(pair.pair_v2(), "pair-v2.apk")


def store_dir(name="baseline") -> Path:
    """The runner confines path arguments to its sandbox, so a store lives there."""
    path = sandbox() / name
    path.mkdir(parents=True, exist_ok=True)
    return path


def test_first_run_records_a_baseline_and_says_so(builds):
    v1, _v2 = builds
    store = store_dir()
    body = document(run("--apk", v1, "--baseline-store", store, "--json"))
    assert body["results"]["delta"] is None
    assert body["results"]["baseline"]["recorded"] is True
    assert body["results"]["baseline"]["first_run"] is True
    assert "baseline recorded" in body["summary"]
    assert "no previous version" in body["summary"]
    written = store / ("%s.json" % pair.PACKAGE)
    assert written.is_file()
    record = json.loads(written.read_text())
    assert record["record_version"] == 1
    assert record["package"] == pair.PACKAGE
    assert record["version_code"] == 1
    assert sorted(record["deeplinks"]) == ["pair://open"]


def test_second_run_reports_the_component_that_became_reachable(builds):
    v1, v2 = builds
    store = store_dir("baseline-second")
    document(run("--apk", v1, "--baseline-store", store, "--json"))
    body = document(run("--apk", v2, "--baseline-store", store, "--json"))
    delta = body["results"]["delta"]
    assert delta["empty"] is False

    reachable = {item["component"] for item in delta["newly_reachable"]}
    assert reachable == {"com.example.pair.DeepLinkActivity"}
    item = delta["newly_reachable"][0]
    assert item["kind"] == "activity"
    assert item["permission"] is None
    assert item["reachable_by"] == "any app on the device"
    assert item["new_entry_points"] == ["deep link pair://open/promo*"]

    # The ranking puts the new reach first; everything else follows it.
    assert delta["ranked"][0]["signal"] == "component_newly_reachable"
    assert delta["ranked"][0]["component"] == "com.example.pair.DeepLinkActivity"
    assert "newly reachable by an unprivileged app" in body["summary"]
    assert "com.example.pair.DeepLinkActivity" in body["summary"]
    assert body["findings"][0]["severity"] == "high"

    assert delta["permissions_added"] == ["android.permission.READ_SMS"]
    assert delta["native_libraries_added"] == ["lib/arm64-v8a/libpair.so"]
    assert delta["sdk_changed"]["previous"]["target_sdk"] == 28
    assert delta["sdk_changed"]["current"]["target_sdk"] == 34
    assert delta["sdk_changed"]["exported_semantics_changed"] is True
    assert "pair://open/promo*" in delta["deeplinks_added"]
    assert "https://example.test/pay*" in delta["deeplinks_added"]

    added = {item["name"]: item for item in delta["components_added"]}
    assert added["com.example.pair.WebViewActivity"]["reachable"] is True
    # The guarded receiver is exported in both builds and must not be called new.
    assert "com.example.pair.PushReceiver" not in {item["component"] for item in delta["newly_reachable"]}


def test_the_reverse_direction_reports_the_loss(builds):
    v1, v2 = builds
    store = store_dir("baseline-reverse")
    document(run("--apk", v2, "--baseline-store", store, "--json"))
    body = document(run("--apk", v1, "--baseline-store", store, "--json"))
    delta = body["results"]["delta"]
    assert delta["newly_reachable"] == []
    lost = {item["component"]: item for item in delta["no_longer_reachable"]}
    assert "com.example.pair.DeepLinkActivity" in lost
    assert lost["com.example.pair.DeepLinkActivity"]["why"] == "no longer exported"


def test_the_same_build_twice_is_empty(builds):
    _v1, v2 = builds
    store = store_dir("baseline-same")
    document(run("--apk", v2, "--baseline-store", store, "--json"))
    body = document(run("--apk", v2, "--baseline-store", store, "--json"))
    delta = body["results"]["delta"]
    assert delta["empty"] is True
    assert delta["newly_reachable"] == []
    assert delta["ranked"] == []
    assert body["findings"] == []
    assert "no change in the attack surface" in body["summary"]


def test_a_previous_build_can_be_given_directly(builds):
    v1, v2 = builds
    body = document(run("--apk", v2, "--previous", v1, "--json"))
    delta = body["results"]["delta"]
    assert body["results"]["previous"]["source"] == "previous_apk"
    assert {item["component"] for item in delta["newly_reachable"]} == \
        {"com.example.pair.DeepLinkActivity"}


def test_without_a_previous_build_there_is_no_delta(builds):
    v1, _v2 = builds
    body = document(run("--apk", v1, "--json"))
    assert body["results"]["delta"] is None
    assert body["results"]["baseline"]["recorded"] is False
    assert "nothing to compare" in body["summary"]
    assert "baseline" in body["results"]["note"]


def test_a_different_signer_is_a_change(builds):
    """The record-level case: two records that differ only in whose key signed them."""
    import apk_version_diff as diff_tool

    v1, _v2 = builds
    body = document(run("--apk", v1, "--record-out", sandbox() / "signed.json", "--json"))
    record = body["results"]["record"]
    other = json.loads(json.dumps(record))
    other["signing"] = {"schemes": ["v2"], "signers": [{"sha256": "00" * 32, "subject": "Someone Else"}],
                        "digest_verified": False}
    delta = diff_tool.diff(other, record)
    assert delta["signing_changed"]["changed"] is True
    assert "different certificate" in delta["signing_changed"]["why"]
    assert any(item["signal"] == "signing_identity_changed" for item in delta["ranked"])


def test_a_record_from_another_tool_is_refused(builds):
    v1, _v2 = builds
    path = sandbox() / "not-a-record.json"
    path.write_text(json.dumps({"tool": "something_else"}))
    result = run("--apk", v1, "--baseline", path, "--json")
    assert result["exit_code"] == 2
    assert json.loads(result["stdout"])["refusal"]["class"] == "unreadable"
