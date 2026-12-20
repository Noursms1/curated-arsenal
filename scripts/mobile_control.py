#!/usr/bin/env python3
"""Synthetic APK and IPA fixtures for the two mobile manifest auditors.

    python3 scripts/mobile_control.py

Both tools read a manifest inside a container, so a container is the whole
fixture: a zip holding an AndroidManifest.xml, and a zip holding
Payload/App.app/Info.plist. Each is built twice - one carrying known problems and
one clean - so a tool that reports everything and a tool that reports nothing
cannot both pass.

This proves the parsers and their refusal path. It says nothing about a real
application bundle, and the matrix rows say so.
"""
import json
import os
import plistlib
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ANDROID = os.path.join(ROOT, "data", "scripts", "android_manifest_audit.py")
IOS = os.path.join(ROOT, "data", "scripts", "ios_app_plist_audit.py")

DIRTY_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.arsenal.control">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="21"/>
  <uses-permission android:name="android.permission.READ_SMS"/>
  <application android:allowBackup="true" android:debuggable="true"/>
</manifest>
"""

CLEAN_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="test.arsenal.clean">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:allowBackup="false" android:debuggable="false"/>
</manifest>
"""

DIRTY_PLIST = {
    "CFBundleIdentifier": "test.arsenal.control",
    "CFBundleShortVersionString": "1.0",
    "MinimumOSVersion": "12.0",
    "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": True},
    "UIFileSharingEnabled": True,
}

CLEAN_PLIST = {
    "CFBundleIdentifier": "test.arsenal.clean",
    "CFBundleShortVersionString": "1.0",
    "MinimumOSVersion": "15.0",
    "NSAppTransportSecurity": {"NSAllowsArbitraryLoads": False},
    "UIFileSharingEnabled": False,
}


def build(directory):
    paths = {}
    for name, manifest in (("control.apk", DIRTY_MANIFEST), ("clean.apk", CLEAN_MANIFEST)):
        path = os.path.join(directory, name)
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("AndroidManifest.xml", manifest)
        paths[name] = path
    for name, info in (("control.ipa", DIRTY_PLIST), ("clean.ipa", CLEAN_PLIST)):
        path = os.path.join(directory, name)
        with zipfile.ZipFile(path, "w") as archive:
            archive.writestr("Payload/App.app/Info.plist", plistlib.dumps(info))
        paths[name] = path
    return paths


def run(tool, path):
    done = subprocess.run([sys.executable, tool, path], capture_output=True, text=True,
                          timeout=120, cwd=ROOT)
    text = done.stdout + done.stderr
    start = text.find("{")
    payload = json.JSONDecoder().raw_decode(text[start:])[0] if start >= 0 else {}
    return {"status": payload.get("status"), "findings": len(payload.get("findings", []))}


def control():
    with tempfile.TemporaryDirectory() as directory:
        paths = build(directory)
        result = {
            "android_control": run(ANDROID, paths["control.apk"]),
            "android_clean": run(ANDROID, paths["clean.apk"]),
            "ios_control": run(IOS, paths["control.ipa"]),
            "ios_clean": run(IOS, paths["clean.ipa"]),
        }
    ok = (result["android_control"]["findings"] > 0
          and result["android_clean"]["findings"] == 0
          and result["ios_control"]["findings"] > 0
          and result["ios_clean"]["findings"] == 0)
    return {"control": "ok" if ok else "failed", "note": "parses synthetic containers, "
            "not real application bundles", "detail": result}


def main():
    print(json.dumps(control(), indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
