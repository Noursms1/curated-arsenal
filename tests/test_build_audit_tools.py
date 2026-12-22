# -*- coding: utf-8 -*-
"""The build-audit tools against synthetic artefacts built here.

Three tools review something the caller maintains rather than a live service:
an Android manifest, an iOS app's Info.plist, and a source tree. Each is run
here the way the app runs it, through `engine.runner`, against a fixture
generated in this file or by the verifier's sample builders.

Every fixture is synthetic. The compiled-manifest case matters because that is
what a real APK carries, so the Android tool is checked against both forms and
the two reports must be identical.
"""
from __future__ import annotations

import json
import os
import plistlib
import struct
import sys
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

import pytest

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from engine import runner  # noqa: E402

MANIFEST = """<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.example.fixture">
<uses-sdk android:minSdkVersion="24" android:targetSdkVersion="35"/>
<application android:debuggable="true" android:allowBackup="false" android:networkSecurityConfig="@xml/test_config">
<activity android:name=".Fixture" android:exported="true"><intent-filter/></activity>
<receiver android:name=".FixtureReceiver"/>
<provider android:name=".FixtureProvider" android:exported="false"/>
</application></manifest>"""

NETWORK = """<network-security-config><base-config cleartextTrafficPermitted="false"/>
<domain-config cleartextTrafficPermitted="true"><domain>example.invalid</domain></domain-config>
<debug-overrides/></network-security-config>"""


def sandbox() -> Path:
    """The runner sandbox: argv paths must stay inside it, so fixtures live here."""
    return Path(runner.work_dir())


def run(script, *args):
    """Start one tool the way the app does: same sandbox, same scrubbed environment.

    A non-zero exit is a result to assert on, not a harness failure, so the
    status field is left alone here and checked by each test.
    """
    return runner.run_tool(os.path.join(BASE_DIR, "data", "scripts", script), [str(a) for a in args], timeout=60)


def report(result):
    assert result["exit_code"] == 0, result["stderr"]
    assert result["stderr"] == ""
    return json.loads(result["stdout"])


def compiled_xml(xml_text, utf8=True):
    """Compile XML to the Android binary form the way aapt lays it out.

    A string pool chunk, then one start-element chunk per element with an
    attribute table, then the matching end-element chunks.
    """
    pool, nodes = [], []
    none = 0xFFFFFFFF

    def ref(text):
        if text is None:
            return none
        if text not in pool:
            pool.append(text)
        return pool.index(text)

    def qname(name):
        if name.startswith("{"):
            uri, local = name[1:].split("}", 1)
            return ref(uri), ref(local)
        return none, ref(name)

    def chunk(kind, extra, content):
        return struct.pack("<HHI", kind, 8 + len(extra), 8 + len(extra) + len(content)) + extra + content

    def visit(node):
        data = bytearray()
        for key, value in node.attrib.items():
            attr_ns, attr_key = qname(key)
            if value in ("true", "false"):
                kind, number = 0x12, (0xFFFFFFFF if value == "true" else 0)
            elif value.isdecimal():
                kind, number = 0x10, int(value)
            elif value.startswith("@"):
                kind, number = 0x01, 0x7F010001
            else:
                kind, number = 0x03, ref(value)
            data.extend(struct.pack("<IIIHBBI", attr_ns, attr_key, none, 8, 0, kind, number))
        qualified = struct.pack("<II", *qname(node.tag))
        ext = qualified + struct.pack("<6H", 20, 20, len(node.attrib), 0, 0, 0)
        node_header = struct.pack("<II", 1, none)
        nodes.append(chunk(0x0102, node_header, ext + data))
        for child in node:
            visit(child)
        nodes.append(chunk(0x0103, node_header, qualified))

    visit(ET.fromstring(xml_text))
    offsets, text = bytearray(), bytearray()
    for string in pool:
        offsets.extend(struct.pack("<I", len(text)))
        units = len(string.encode("utf-16le")) // 2
        if utf8:
            raw = string.encode("utf-8")
            text.extend(bytes([units, len(raw)]) + raw + bytes(1))
        else:
            text.extend(struct.pack("<H", units) + string.encode("utf-16le") + bytes(2))
    text.extend(bytes((-len(text)) % 4))
    string_header = struct.pack("<5I", len(pool), 0, 0x100 if utf8 else 0, 28 + len(offsets), 0)
    return chunk(3, b"", chunk(1, string_header, offsets + text) + b"".join(nodes))


def apk(name="fixture.apk", manifest=MANIFEST.encode("utf-8"), compression=zipfile.ZIP_DEFLATED):
    path = sandbox() / name
    with zipfile.ZipFile(path, "w", compression) as archive:
        archive.writestr("AndroidManifest.xml", manifest)
    return path


def ipa(name="fixture.ipa", apps=("Fixture",)):
    path = sandbox() / name
    info = {
        "CFBundleIdentifier": "test.example.fixture",
        "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True,
                                   "NSExceptionDomains": {"example.invalid": {}}},
        "CFBundleURLTypes": [{"CFBundleURLSchemes": ["MockA", "MOCKA", "mockB"]}],
        "UIFileSharingEnabled": False,
        "LSSupportsOpeningDocumentsInPlace": True,
    }
    with zipfile.ZipFile(path, "w") as archive:
        for app in apps:
            archive.writestr("Payload/%s.app/Info.plist" % app, plistlib.dumps(info, fmt=plistlib.FMT_BINARY))
        archive.writestr("Payload/Fixture.app/Frameworks/Test.framework/Test", b"fixture")
        archive.writestr("Payload/Fixture.app/PlugIns/Ext.appex/Info.plist", b"ignored")
    return path


def source_tree(secret="fixture_j7QLmt480M"):
    root = sandbox() / "source"
    root.mkdir(exist_ok=True)
    (root / "module.py").write_text(
        "from pickle import loads as read\nimport subprocess as command\n"
        'API_KEY = "%s"\n'
        'eval("1")\nexec("")\nread(b"")\n'
        'command.run("true", shell=True)\n'
        'cursor.execute("SELECT id FROM records " + clause)\n'
        'cursor.execute("SELECT id FROM records WHERE id = ?", (value,))\n' % secret,
        encoding="utf-8",
    )
    (root / ".env").write_text('DATABASE_PASSWORD=%s\nTOKEN="dummy-value"\n' % secret, encoding="utf-8")
    (root / "broken.py").write_text("???\n", encoding="utf-8")
    (root / "requirements-test.txt").write_text("Fixture_Pkg==1.2.3\nignored>=1\n", encoding="utf-8")
    (root / "package-lock.json").write_text(
        json.dumps({"packages": {"": {}, "node_modules/sample-fixture": {"version": "4.2.0"}}}),
        encoding="utf-8",
    )
    try:
        (root / "unreadable.py").symlink_to(sandbox() / "outside.py")
    except (OSError, NotImplementedError):
        # Windows refuses to create a symlink without a privilege it does not
        # grant by default. The audit still has to skip a non-regular file, so
        # the test says why it cannot check that here instead of failing.
        pytest.skip("this platform does not allow creating a symlink")
    (sandbox() / "outside.py").write_text('eval("outside")\n', encoding="utf-8")
    (root / "vendor").mkdir(exist_ok=True)
    (root / "vendor" / "vendor.py").write_text('eval("outside")\n', encoding="utf-8")
    return root


def advisories():
    path = sandbox() / "advisories.json"
    path.write_text(json.dumps([
        {"ecosystem": "pypi", "name": "fixture-pkg", "version": "1.2.3", "id": "FIXTURE-1"},
        {"ecosystem": "pypi", "name": "fixture-pkg", "version": "2.0", "id": "FIXTURE-UNMATCHED"},
        {"ecosystem": "npm", "name": "sample-fixture", "version": "4.2.0", "id": "FIXTURE-2"},
    ]), encoding="utf-8")
    return path


def test_android_manifest_settings_are_reported():
    network = sandbox() / "network.xml"
    network.write_text(NETWORK, encoding="utf-8")
    result = run("android_manifest_audit.py", apk(), "--network-config", network)
    data = report(result)
    assert data["package"] == "test.example.fixture"
    assert (data["min_sdk_declared"], data["target_sdk_declared"]) == ("24", "35")
    assert data["debuggable_declared"] is True
    assert data["allow_backup_declared"] is False
    assert data["components"]["activity"]["explicitly_exported"] == 1
    assert data["components"]["activity"]["with_intent_filters"] == 1
    assert data["components"]["receiver"]["unset_or_unresolved"] == 1
    assert data["components"]["provider"]["explicitly_unexported"] == 1
    assert data["network_config_referenced"] is True
    assert data["network_config_review"]["cleartext_enabled_config_count"] == 1
    assert data["network_config_review"]["debug_overrides_declared"] is True
    assert "example.invalid" not in result["stdout"]


def test_compiled_manifest_reports_the_same_as_the_plain_one():
    plain = sandbox() / "manifest.xml"
    plain.write_text(MANIFEST, encoding="utf-8")
    baseline = report(run("android_manifest_audit.py", plain))
    # A run now says how many files and bytes it read, and these two inputs are
    # not the same size: those two numbers describe the run, not the manifest, so
    # they are taken out of both sides and what is compared is the report.
    for key in ("files_examined", "bytes_examined"):
        baseline.pop(key, None)
    for utf8 in (True, False):
        path = apk(manifest=compiled_xml(MANIFEST, utf8))
        reported = report(run("android_manifest_audit.py", path))
        for key in ("files_examined", "bytes_examined"):
            reported.pop(key, None)
        assert reported == baseline, "utf8=%s" % utf8


def test_a_broken_manifest_fails_with_exit_2_and_nothing_on_stdout():
    path = apk(manifest=bytes([3, 0, 8, 0]))
    result = run("android_manifest_audit.py", path)
    assert result["exit_code"] == 2
    assert result["stdout"] == ""
    assert "truncated Android XML chunk" in result["stderr"]


def test_a_manifest_with_a_doctype_is_refused():
    path = sandbox() / "AndroidManifest.xml"
    path.write_text("<!DOCTYPE manifest><manifest/>", encoding="utf-8")
    result = run("android_manifest_audit.py", path)
    assert result["exit_code"] == 2
    assert "without DTDs" in result["stderr"]


def test_ios_plist_is_read_in_both_encodings():
    for fmt in (plistlib.FMT_BINARY, plistlib.FMT_XML):
        path = sandbox() / "fixture.ipa"
        info = {
            "CFBundleIdentifier": "test.example.fixture",
            "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True,
                                       "NSExceptionDomains": {"example.invalid": {}}},
            "CFBundleURLTypes": [{"CFBundleURLSchemes": ["MockA", "MOCKA", "mockB"]}],
            "UIFileSharingEnabled": False,
            "LSSupportsOpeningDocumentsInPlace": True,
        }
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("Payload/Fixture.app/Info.plist", plistlib.dumps(info, fmt=fmt))
            archive.writestr("Payload/Fixture.app/Frameworks/Test.framework/Test", b"fixture")
            archive.writestr("Payload/Fixture.app/PlugIns/Ext.appex/Info.plist", b"ignored")
        result = run("ios_app_plist_audit.py", path)
        data = report(result)
        assert data["bundle_id"] == "test.example.fixture"
        assert data["ats_declared_flags"]["NSAllowsArbitraryLoads"] is True
        assert data["ats_declared_flags"]["NSAllowsLocalNetworking"] is None
        assert data["ats_exception_domain_count"] == 1
        assert data["url_scheme_count"] == 2
        assert data["file_sharing_declared"] is False
        assert data["open_documents_in_place_declared"] is True
        assert data["embedded_frameworks"] == ["Test.framework"]
        assert "example.invalid" not in result["stdout"]
        assert "mockB" not in result["stdout"]


def test_an_ipa_with_two_top_level_apps_is_refused():
    result = run("ios_app_plist_audit.py", ipa(apps=("A", "B")))
    assert result["exit_code"] == 2
    assert result["stdout"] == ""
    assert "exactly one top-level app" in result["stderr"]


def test_source_audit_reports_shapes_and_never_echoes_the_value():
    secret = "fixture_j7QLmt480M"
    result = run("source_tree_audit.py", source_tree(secret), "--advisories", advisories())
    data = report(result)
    assert secret not in result["stdout"]
    assert "SELECT id" not in result["stdout"]
    findings = data["findings"]
    assert len(findings) == 9
    assert {f["rule"]: f["line"] for f in findings if f["file"] == "module.py"} == {
        "literal-credential-assignment": 3, "python-eval": 4, "python-exec": 5,
        "python-pickle-loads": 6, "python-subprocess-shell": 7, "python-sql-string-concat": 8,
    }
    assert {f["advisory"] for f in findings if "advisory" in f} == {"FIXTURE-1", "FIXTURE-2"}
    assert {row["file"]: row["reason"] for row in data["skipped"]} == {
        "broken.py": "python_parse_failed", "unreadable.py": "symlink_or_non_regular_file",
    }
    assert data["truncated"] is False


def test_source_audit_does_not_claim_advisory_coverage_without_a_list():
    root = sandbox() / "plain"
    root.mkdir(exist_ok=True)
    (root / "requirements.txt").write_text("example==2.0\n", encoding="utf-8")
    data = report(run("source_tree_audit.py", root))
    assert data["advisory_mode"] == "no-advisory-list-supplied"
    assert data["dependency_manifests"][0]["exact_versions_read"] == 1
