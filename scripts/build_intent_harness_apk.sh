#!/usr/bin/env bash
# Builds the intent harness APK from the sources in harness/intent, with the
# Android SDK build-tools the runner already has. No Gradle, no network, no
# committed binary: the APK exists only inside the job that runs it.
#
# Why the harness is built rather than downloaded: it has to be a package nobody
# else can have signed, installed beside the target and uninstalled afterwards.
# A prebuilt APK in a repository is an opaque blob; this one is 500 lines of Java
# a reader can check, and its signature is a throwaway key made in the same job.
#
# Usage: build_intent_harness_apk.sh <output.apk>
set -euo pipefail

out=${1:?usage: build_intent_harness_apk.sh <output.apk>}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
src_dir="$here/harness/intent"
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}
if [ -z "$sdk" ]; then
  echo "ANDROID_SDK_ROOT / ANDROID_HOME is not set" >&2
  exit 1
fi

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
echo "android.jar: $android_jar"
echo "build-tools: $build_tools_dir"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/classes" "$work/dex"

mapfile -t sources < <(find "$src_dir/src" -name '*.java' | sort)
[ "${#sources[@]}" -gt 0 ] || { echo "no java sources under $src_dir/src" >&2; exit 1; }
javac --release 11 -classpath "$android_jar" -d "$work/classes" "${sources[@]}"

find "$work/classes" -name '*.class' -print0 \
  | xargs -0 d8 --lib "$android_jar" --min-api 21 --output "$work/dex"

aapt2 link --manifest "$src_dir/AndroidManifest.xml" -I "$android_jar" \
  --auto-add-overlay -o "$work/base.apk"

( cd "$work/dex" && zip -q -X "$work/base.apk" classes.dex )

# The one permission check that matters at build time: the stage-four bound says
# no data leaves the device, and an INTERNET permission would make that a promise
# instead of a property. A harness that asks for the network is not the harness
# this repository builds, so the build refuses rather than warning.
perms=$(aapt2 dump permissions "$work/base.apk")
echo "declared permissions:"
printf '%s\n' "$perms"
if printf '%s' "$perms" | grep -q 'android.permission.INTERNET'; then
  echo "refusing: the harness declares android.permission.INTERNET" >&2
  exit 1
fi

keytool -genkeypair -keystore "$work/harness.keystore" -storetype PKCS12 \
  -storepass harness -keypass harness -alias harness -keyalg RSA -keysize 2048 \
  -validity 10000 -dname "CN=PCT Intent Harness, O=PCT CI" >/dev/null 2>&1

zipalign -f 4 "$work/base.apk" "$work/aligned.apk"
apksigner sign --ks "$work/harness.keystore" --ks-pass pass:harness \
  --key-pass pass:harness --out "$out" "$work/aligned.apk"
apksigner verify --print-certs "$out" | head -5
echo "built $out ($(wc -c < "$out") bytes)"
