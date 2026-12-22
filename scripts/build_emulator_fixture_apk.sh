#!/usr/bin/env bash
# Builds a throwaway APK from source with the Android SDK build-tools the CI runner
# already has. No Gradle, no network, no committed binary.
#
# Why a fixture instead of a real app: a target program's APK must never be
# committed to this repository, and a CI job that fetches one from a third party
# is a job that breaks when that third party moves. This job only needs a package
# the emulator can install, so it makes its own: one activity, one dex, a
# throwaway signature, and a package name that cannot collide with anything real.
#
# Usage: build_emulator_fixture_apk.sh <output.apk>
set -euo pipefail

out=${1:?usage: build_emulator_fixture_apk.sh <output.apk>}
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}
if [ -z "$sdk" ]; then
  echo "ANDROID_SDK_ROOT / ANDROID_HOME is not set" >&2
  exit 1
fi

# Newest installed platform and build-tools. The runner image ships several of
# each, and pinning a build-tools version here would rot the moment the image
# moves; the workflow prunes the rest and prints what it kept.
# Stable platforms only: the runner image ships a beta (android-38.0-beta1 at the
# time of writing), and compiling the fixture against a beta android.jar buys
# nothing and can change under us.
platform_dir=$(ls -1d "$sdk"/platforms/android-* 2>/dev/null \
  | grep -Ev '(beta|preview|canary|-rc)' | sort -V | tail -1)
[ -n "$platform_dir" ] || platform_dir=$(ls -1d "$sdk"/platforms/android-* 2>/dev/null | sort -V | tail -1)
build_tools_dir=$(ls -1d "$sdk"/build-tools/* 2>/dev/null | sort -V | tail -1)
if [ -z "$platform_dir" ] || [ -z "$build_tools_dir" ]; then
  echo "no platforms/android-* or build-tools/* installed under $sdk" >&2
  exit 1
fi
android_jar=$platform_dir/android.jar
export PATH="$build_tools_dir:$PATH"

package=com.pct.emulatorfixture
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/src/${package//.//}" "$work/classes" "$work/dex"

cat > "$work/AndroidManifest.xml" <<'XML'
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.pct.emulatorfixture"
    android:versionCode="1"
    android:versionName="1.0">
    <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="35" />
    <application android:label="Emulator Fixture">
        <activity android:name=".FixtureActivity" android:exported="true" />
    </application>
</manifest>
XML

cat > "$work/src/com/pct/emulatorfixture/FixtureActivity.java" <<'JAVA'
package com.pct.emulatorfixture;

import android.app.Activity;
import android.os.Bundle;
import android.util.Log;

/** Nothing but proof the package runs: logs one line when the activity is created. */
public final class FixtureActivity extends Activity {
    private static final String TAG = "PctEmulatorFixture";

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Log.i(TAG, "fixture activity created");
    }
}
JAVA

javac --release 11 -classpath "$android_jar" -d "$work/classes" \
  "$work/src/com/pct/emulatorfixture/FixtureActivity.java"

find "$work/classes" -name '*.class' -print0 \
  | xargs -0 d8 --lib "$android_jar" --min-api 21 --output "$work/dex"

aapt2 link --manifest "$work/AndroidManifest.xml" -I "$android_jar" \
  --auto-add-overlay -o "$work/base.apk"

# The dex goes in at the archive root, where the runtime looks for it.
( cd "$work/dex" && zip -q -X "$work/base.apk" classes.dex )

# A throwaway self-signed key: this package never leaves a CI runner, so there is
# nothing for the signature to protect and nothing worth keeping.
keytool -genkeypair -keystore "$work/fixture.keystore" -storetype PKCS12 \
  -storepass fixture -keypass fixture -alias fixture -keyalg RSA -keysize 2048 \
  -validity 10000 -dname "CN=Emulator Fixture, O=PCT CI" >/dev/null 2>&1

zipalign -f 4 "$work/base.apk" "$work/aligned.apk"
apksigner sign --ks "$work/fixture.keystore" --ks-pass pass:fixture \
  --key-pass pass:fixture --out "$out" "$work/aligned.apk"
apksigner verify --print-certs "$out"
echo "built $out ($(wc -c < "$out") bytes)"
