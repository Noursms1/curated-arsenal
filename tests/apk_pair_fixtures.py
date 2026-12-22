# -*- coding: utf-8 -*-
"""Two builds of one package, written here, so a diff has a known answer.

`apk_version_diff` claims that a component became reachable between two builds,
and `apk_deeplink_map` claims that a URI is declared and who receives it. A
sample downloaded from a mirror cannot check either claim, because nobody knows
what the right answer was for that file. Here the manifests are text this module
writes, the DEX files are built by `re_fixtures.build_dex`, and the ground truth
is what the builders put in:

  * `pair_v1` - a deep-link activity that is exported=false, a main activity with
    a filter and no exported attribute on targetSdk 28, no native library;
  * `pair_v2` - the same activity exported, a second link on a path prefix, a new
    exported activity with an https link, a new permission, a guarded receiver,
    a native library, and targetSdk 34 so the SDK move changes what a filter means;
  * `no_deeplinks` - a package whose filters carry no `<data>` at all.

The strings in each DEX name the routing the app builds (`pair://open?screenType=`)
so the map's keys, values and screens can be asserted against what was written.
"""

from __future__ import annotations

import io
import zipfile

import re_fixtures

PACKAGE = "com.example.pair"
NAMESPACE = 'xmlns:android="http://schemas.android.com/apk/res/android"'

V1_MANIFEST = """<manifest %s package="com.example.pair" android:versionCode="1" android:versionName="1.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <application android:label="Pair">
    <activity android:name="com.example.pair.MainActivity">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <activity android:name="com.example.pair.DeepLinkActivity" android:exported="false">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="pair" android:host="open"/>
      </intent-filter>
    </activity>
    <service android:name="com.example.pair.SyncService" android:exported="false"/>
    <receiver android:name="com.example.pair.PushReceiver" android:exported="true"
              android:permission="com.example.pair.permission.PUSH"/>
  </application>
</manifest>
""" % NAMESPACE

V2_MANIFEST = """<manifest %s package="com.example.pair" android:versionCode="2" android:versionName="2.0">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="34"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.READ_SMS"/>
  <application android:label="Pair">
    <activity android:name="com.example.pair.MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
    <activity android:name="com.example.pair.DeepLinkActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="pair" android:host="open"/>
      </intent-filter>
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="pair" android:host="open" android:pathPrefix="/promo"/>
      </intent-filter>
    </activity>
    <activity android:name="com.example.pair.WebViewActivity" android:exported="true">
      <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="example.test" android:pathPrefix="/pay"/>
      </intent-filter>
    </activity>
    <activity android:name="com.example.pair.RefLinkActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="@0x7f010001" android:host="open"/>
      </intent-filter>
    </activity>
    <service android:name="com.example.pair.SyncService" android:exported="false"/>
    <receiver android:name="com.example.pair.PushReceiver" android:exported="true"
              android:permission="com.example.pair.permission.PUSH"/>
  </application>
</manifest>
""" % NAMESPACE

NO_LINK_MANIFEST = """<manifest %s package="com.example.plain" android:versionCode="7" android:versionName="7.0">
  <uses-sdk android:minSdkVersion="23" android:targetSdkVersion="33"/>
  <application android:label="Plain">
    <activity android:name="com.example.plain.MainActivity" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.MAIN"/>
        <category android:name="android.intent.category.LAUNCHER"/>
      </intent-filter>
    </activity>
  </application>
</manifest>
""" % NAMESPACE

V1_STRINGS = [
    "pair://open?screenType=PAYMENTHISTORY",
    "pair://open?screenType=HELPCENTER&bookingCode=",
    "screenType",
    "bookingCode",
    "PAYMENTHISTORY",
    "HELPCENTER",
    "ALLSUBSCRIPTIONS",
    "https://example.test/pay",
]

V2_STRINGS = V1_STRINGS + [
    "pair://open?screenType=ALLSUBSCRIPTIONS",
    "https://example.test/pay/express?bookingCode=",
    "EXPRESS",
]

CLASSES = [
    "Lcom/example/pair/MainActivity;",
    "Lcom/example/pair/DeepLinkActivity;",
    "Lcom/example/pair/PaymentHistoryActivity;",
    "Lcom/example/pair/HelpCenterActivity;",
    "Lcom/example/pair/WebViewActivity;",
    "Lcom/example/pair/RefLinkActivity;",
]

PLAIN_STRINGS = ["com.example.plain.MainActivity"]
PLAIN_CLASSES = ["Lcom/example/plain/MainActivity;"]

NATIVE_LIBRARY = ("lib/arm64-v8a/libpair.so", b"\x7fELF" + b"\x00" * 60, zipfile.ZIP_STORED)


def build_package(manifest, strings, classes, extra_members=()):
    """A zip with a text manifest, one DEX, and whatever else the caller names."""
    dex = re_fixtures.build_dex(list(strings), list(classes))
    members = [
        ("AndroidManifest.xml", manifest.encode("utf-8"), zipfile.ZIP_DEFLATED),
        ("classes.dex", dex, zipfile.ZIP_DEFLATED),
        ("resources.arsc", b"ARSC" + bytes(range(0, 64)), zipfile.ZIP_STORED),
    ]
    members += list(extra_members)
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, payload, method in members:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = method
            archive.writestr(info, payload)
    return buffer.getvalue()


def pair_v1():
    """The earlier build: the deep-link activity is not exported, no native library."""
    return build_package(V1_MANIFEST, V1_STRINGS, CLASSES)


def pair_v2():
    """The later build: the same activity exported, a new https link, a library, targetSdk 34."""
    return build_package(V2_MANIFEST, V2_STRINGS, CLASSES, extra_members=[NATIVE_LIBRARY])


def no_deeplinks():
    """A package whose filters carry no `<data>`, so there is nothing to drive."""
    return build_package(NO_LINK_MANIFEST, PLAIN_STRINGS, PLAIN_CLASSES)


TRUTH = {
    "v1": {
        "package": PACKAGE,
        "version_code": 1,
        "version_name": "1.0",
        "target_sdk": 28,
        "exported_components": ["com.example.pair.MainActivity",
                                "com.example.pair.PushReceiver"],
        "reachable_components": ["com.example.pair.MainActivity"],
        "guarded_components": {"com.example.pair.PushReceiver":
                               "com.example.pair.permission.PUSH"},
        "deeplinks": ["pair://open"],
        "native_libraries": [],
    },
    "v2": {
        "package": PACKAGE,
        "version_code": 2,
        "version_name": "2.0",
        "target_sdk": 34,
        "newly_reachable": "com.example.pair.DeepLinkActivity",
        "new_deeplinks": ["pair://open/promo*", "https://example.test/pay*", "@0x7f010001://open"],
        "new_permissions": ["android.permission.READ_SMS"],
        "native_libraries": ["lib/arm64-v8a/libpair.so"],
    },
}
