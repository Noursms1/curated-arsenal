# -*- coding: utf-8 -*-
"""The exported surface is what the platform exposes, not what the attribute says.

A component with an intent filter and no android:exported is exported on an app
that targets API 30 or lower, and not exported from API 31, where the build
requires the attribute at all. The tool listed only the declared true values, so
on a targetSdk 28 app it named a fraction of what another app can reach - the
report read as a short list rather than as a gap.

Each case here is one branch of that rule, and each asserts the two things that
make the report usable: the declared value and the effective value are both
present, and the component is named in `exported` exactly when the platform would
expose it.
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

from engine import runner  # noqa: E402

# One manifest, two SDK branches. Every component shape that the rule can act on
# is here: a filter with no attribute, no filter and no attribute, a filter
# declared not exported, and no filter declared exported.
COMPONENTS = """
<activity android:name=".FilterNoAttribute"><intent-filter><action android:name="com.example.OPEN"/></intent-filter></activity>
<activity android:name=".NoFilterNoAttribute"/>
<activity android:name=".FilterDeclaredFalse" android:exported="false"><intent-filter><action android:name="com.example.CLOSED"/></intent-filter></activity>
<service android:name=".NoFilterDeclaredTrue" android:exported="true"/>
<receiver android:name=".FilterNoAttributeGuarded" android:permission="com.example.SENDER"><intent-filter><action android:name="com.example.RECEIVE"/></intent-filter></receiver>
<provider android:name=".ProviderNoAttribute" android:authorities="com.example.provider"/>
"""

MANIFEST_28 = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.example.exports">
<uses-sdk android:minSdkVersion="16" android:targetSdkVersion="28"/>
<application>%s</application></manifest>""" % COMPONENTS

MANIFEST_31 = MANIFEST_28.replace('android:targetSdkVersion="28"', 'android:targetSdkVersion="31"')

# No uses-sdk at all: the platform falls back to minSdk, and the report has to say
# that the number it applied was a fallback rather than a declaration.
MANIFEST_NO_TARGET = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.example.exports">
<uses-sdk android:minSdkVersion="24"/>
<application>%s</application></manifest>""" % COMPONENTS


def sandbox() -> Path:
    return Path(runner.work_dir())


def apk(name: str, manifest: str) -> Path:
    path = sandbox() / name
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest.encode("utf-8"))
    return path


def report(name: str, manifest: str):
    result = runner.run_tool(os.path.join(BASE_DIR, "data", "scripts", "android_manifest_audit.py"),
                             [str(apk(name, manifest))], timeout=60)
    assert result["exit_code"] == 0, result["stderr"]
    return json.loads(result["stdout"])


def named(body, kind: str):
    return {component["name"]: component for component in body["results"]["components"][kind]["exported"]}


def test_a_filter_with_no_attribute_is_exported_on_target_sdk_28():
    body = report("exports28.apk", MANIFEST_28)
    activities = named(body, "activity")
    assert ".FilterNoAttribute" in activities, "the platform exposes it, so the report has to name it"
    entry = activities[".FilterNoAttribute"]
    assert entry["declared_exported"] is None, "the attribute is absent and the report says so"
    assert entry["effective_exported"] is True
    assert entry["exported_basis"] == "intent_filter_default_exported"
    assert body["results"]["components"]["activity"]["exported_by_default"] == 1
    assert body["results"]["components"]["activity"]["effectively_exported"] == 1
    assert body["results"]["exported_resolution"]["filter_without_attribute_is_exported"] is True
    assert body["results"]["exported_resolution"]["target_sdk"] == 28
    assert body["results"]["exported_resolution"]["target_sdk_source"] == "declared_target_sdk"


def test_the_same_component_is_not_exported_on_target_sdk_31():
    body = report("exports31.apk", MANIFEST_31)
    activities = named(body, "activity")
    assert ".FilterNoAttribute" not in activities
    assert body["results"]["components"]["activity"]["effectively_exported"] == 0
    assert body["results"]["components"]["activity"]["exported_by_default"] == 0
    assert body["results"]["exported_resolution"]["filter_without_attribute_is_exported"] is False
    assert body["results"]["exported_resolution"]["target_sdk"] == 31


def test_no_attribute_and_no_filter_is_not_exported_on_either_branch():
    for name, manifest in (("plain28.apk", MANIFEST_28), ("plain31.apk", MANIFEST_31)):
        body = report(name, manifest)
        assert ".NoFilterNoAttribute" not in named(body, "activity")
        provider = body["results"]["components"]["provider"]
        assert provider["effectively_exported"] == 0, name


def test_a_declared_value_beats_the_default_in_both_directions():
    body = report("declared28.apk", MANIFEST_28)
    assert ".FilterDeclaredFalse" not in named(body, "activity"), "declared false stays closed on 28"
    assert ".NoFilterDeclaredTrue" in named(body, "service"), "declared true is exported with no filter"
    entry = named(body, "service")[".NoFilterDeclaredTrue"]
    assert entry["declared_exported"] is True
    assert entry["exported_basis"] == "declared"


def test_an_exported_component_is_a_finding_and_says_which_rule_exported_it():
    body = report("finding28.apk", MANIFEST_28)
    findings = {item["title"]: item for item in body["findings"] if item["kind"] == "android_exported"}
    assert "Exported activity: .FilterNoAttribute" in findings
    default_finding = findings["Exported activity: .FilterNoAttribute"]
    assert "no android:exported" in default_finding["detail"]
    assert "targets API 28" in default_finding["detail"]
    assert "Declare android:exported" in default_finding["remediation"]
    declared_finding = findings["Exported service: .NoFilterDeclaredTrue"]
    assert 'declares android:exported="true"' in declared_finding["detail"]
    assert "Exported activity: .NoFilterNoAttribute" not in findings


def test_the_guard_travels_with_a_component_exported_by_default():
    body = report("guarded28.apk", MANIFEST_28)
    entry = named(body, "receiver")[".FilterNoAttributeGuarded"]
    assert entry["permission"] == "com.example.SENDER"
    finding = {item["title"]: item for item in body["findings"]}["Exported receiver: .FilterNoAttributeGuarded"]
    assert "guarded by com.example.SENDER" in finding["detail"]


def test_a_missing_target_sdk_is_named_as_a_fallback_not_as_a_declaration():
    body = report("notarget.apk", MANIFEST_NO_TARGET)
    resolution = body["results"]["exported_resolution"]
    assert resolution["target_sdk"] == 24
    assert resolution["target_sdk_source"] == "target_sdk_absent_falls_back_to_min_sdk"
    assert resolution["filter_without_attribute_is_exported"] is True
    assert ".FilterNoAttribute" in named(body, "activity")
