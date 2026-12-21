# -*- coding: utf-8 -*-
"""What the APK analyser in his other repository carries, moved into the tools that read the same artefacts.

Two things from that file were worth taking and are checked here: the list of
instrumentation runtimes a native library links, and a permission map for the
manifest. Neither is a copy of its code - the names and the reasons are here, and
each has a positive and a negative case, because a list that only ever fires is a
list nobody has tested.
"""
from __future__ import annotations

import json
import os
import sys
import zipfile
from pathlib import Path

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)
sys.path.insert(0, os.path.join(BASE_DIR, "tests"))

import re_fixtures  # noqa: E402
from engine import runner  # noqa: E402

MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.example.perm">
<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35"/>
<uses-permission android:name="android.permission.RECEIVE_SMS"/>
<uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>
<uses-permission android:name="android.permission.QUERY_ALL_PACKAGES"/>
<uses-permission android:name="android.permission.INTERNET"/>
<application android:debuggable="false" android:allowBackup="false">
<activity android:name=".Main" android:exported="false"/>
</application></manifest>"""


def sandbox() -> Path:
    return Path(runner.work_dir())


def apk(manifest: str = MANIFEST) -> Path:
    path = sandbox() / "perm.apk"
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest.encode("utf-8"))
    return path


def run(script, *args):
    return runner.run_tool(os.path.join(BASE_DIR, "data", "scripts", script),
                           [str(a) for a in args], timeout=60)


def test_the_manifest_names_each_permission_that_reaches_the_person_and_not_the_benign_one():
    result = run("android_manifest_audit.py", apk())
    assert result["exit_code"] == 0, result["stderr"]
    body = json.loads(result["stdout"])
    findings = [item for item in body["findings"]
                if item.get("kind") == "android_dangerous_permission"]
    named = {item["detail"].split(":")[0] for item in findings}
    assert named == {"android.permission.RECEIVE_SMS",
                     "android.permission.SYSTEM_ALERT_WINDOW",
                     "android.permission.QUERY_ALL_PACKAGES"}, named
    assert all("android.permission.INTERNET" != name for name in named), "INTERNET is not suspicious"
    for item in findings:
        assert item["evidence"], item["detail"]
        assert item["why_it_matters"]


def test_a_manifest_with_no_permissions_produces_no_permission_finding():
    plain = MANIFEST.replace('<uses-permission android:name="android.permission.RECEIVE_SMS"/>\n', "")
    plain = plain.replace('<uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>\n', "")
    plain = plain.replace('<uses-permission android:name="android.permission.QUERY_ALL_PACKAGES"/>\n', "")
    result = run("android_manifest_audit.py", apk(plain))
    body = json.loads(result["stdout"])
    assert [item for item in body["findings"] if item.get("kind") == "android_dangerous_permission"] == []


def test_a_native_library_that_links_an_instrumentation_gadget_is_reported():
    linked = sandbox() / "libhooked.so"
    linked.write_bytes(re_fixtures.build_elf(needed_extra=("libfrida-gadget.so",)))
    body = json.loads(run("elf_surface.py", "--binary", linked, "--json")["stdout"])
    assert body["instrumentation"]["imports"] == ["libfrida-gadget.so"]
    assert "libfrida-gadget.so" in body["needed"]


def test_a_native_library_that_links_none_reports_none():
    plain = sandbox() / "libplain.so"
    plain.write_bytes(re_fixtures.build_elf())
    body = json.loads(run("elf_surface.py", "--binary", plain, "--json")["stdout"])
    assert body["instrumentation"]["imports"] == []
    assert body["instrumentation"]["strings"] == []
    assert body["instrumentation"]["declared"], "the declared list travels with the empty answer"
