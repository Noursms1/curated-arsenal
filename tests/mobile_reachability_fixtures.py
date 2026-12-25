# -*- coding: utf-8 -*-
"""A synthetic APK for the reachability tool, built here rather than committed.

The fixture is synthetic and says so: the package name, the hosts and the paths
are made up, and no real application is represented. It exists because the two
APKs already in ``tests/fixtures/apk_surface`` are stubs with no deep-link
carriers, so they prove nothing about the intersection this tool computes.

The manifest is written as plain XML inside the archive. That is deliberate: the
tool's reader accepts both plain XML and compiled AXML (it delegates to
``android_manifest_audit``), and a plain manifest means the test needs no Android
SDK, no build-tools and no committed binary - the same rule the emulator fixture
follows.

What the fixture carries, edge cases rather than only the happy path:

  * a carrier in both places:            https://a.example.com/one
  * a carrier in the manifest only:      https://a.example.com/two
  * a carrier in the config only:        https://a.example.com/config-only
  * a second host carried in both:       https://b.example.com/four
  * a declared path on a hidden component: https://c.example.com/five
  * a declared path behind a permission: https://d.example.com/six
  * an exported component with no data entry: .Plain
  * a data entry with no host:           scheme reachfixture, path /x
  * an extractor that is called:         getStateFromPath, twice
  * an extractor present but never called: extractPathFromURL
"""

from __future__ import annotations

import json
import zipfile

MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
          package="com.pct.reachfixture">
  <uses-sdk android:minSdkVersion="32" android:targetSdkVersion="33" />
  <application android:label="reach fixture">
    <activity android:name=".Main" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="https" android:host="a.example.com" android:path="/one" />
        <data android:scheme="https" android:host="a.example.com" android:path="/two" />
      </intent-filter>
    </activity>
    <activity android:name=".Share" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.DEFAULT" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="https" android:host="b.example.com" android:path="/four" />
      </intent-filter>
    </activity>
    <activity android:name=".Hidden" android:exported="false">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="https" android:host="c.example.com" android:path="/five" />
      </intent-filter>
    </activity>
    <activity android:name=".Guarded" android:exported="true"
              android:permission="com.pct.reachfixture.PRIVATE">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="https" android:host="d.example.com" android:path="/six" />
      </intent-filter>
    </activity>
    <activity android:name=".NoHost" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW" />
        <category android:name="android.intent.category.BROWSABLE" />
        <data android:scheme="reachfixture" android:path="/x" />
      </intent-filter>
    </activity>
    <activity android:name=".Plain" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN" />
        <category android:name="android.intent.category.LAUNCHER" />
      </intent-filter>
    </activity>
  </application>
</manifest>
"""

NATIVE_CONFIG = {
    "version": 1,
    "hosts": {
        "a.example.com": {"paths": ["/one", "/config-only"]},
        "b.example.com": {"paths": ["/four"], "events": ["open"]},
    },
}

BUNDLE = """
// synthetic router bundle, written for the fixture
const state = getStateFromPath(link);
const state2 = getStateFromPath(otherLink);
// extractPathFromURL is imported but never called
const extract = extractPathFromURL;
"""


def build(path):
    """Write the fixture APK and return its path."""
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("AndroidManifest.xml", MANIFEST)
        archive.writestr("assets/deeplinks.json", json.dumps(NATIVE_CONFIG, indent=2))
        archive.writestr("assets/index.android.bundle", BUNDLE)
        archive.writestr("resources.arsc", b"")
    return str(path)
