#!/usr/bin/env bash
# Builds the synthetic app the proof-pack sample is about, with the Android SDK
# build-tools the runner already has. No Gradle, no network, no committed binary
# built by hand: the APK exists only where the SDK is, and the one the pack hashes
# is the one the emulator installed.
#
# Why a real APK and not a zip written by a Python script: the supported claim in
# the sample is an observation of the app answering a caller, and an observation
# needs a build the platform will install and run. A container nobody ran can
# only support claims about its bytes.
#
# The signing key is generated in the job and thrown away with it. The APK that
# comes back from the run is committed as the case's fixture, so the pack's hash
# is the hash of a build that was actually installed, not of a rebuild.
#
# Usage: build_proof_pack_sample_apk.sh <output.apk>
set -euo pipefail

out=${1:?usage: build_proof_pack_sample_apk.sh <output.apk>}
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
src_dir="$here/cases/proof-pack-sample/app"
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

# The app in this sample is read offline and run on one device. A permission it
# does not need is a permission a reader has to account for, so the build refuses
# INTERNET rather than carrying it for symmetry with a real app.
perms=$(aapt2 dump permissions "$work/base.apk")
if printf '%s' "$perms" | grep -q 'android.permission.INTERNET'; then
  echo "refusing: the sample app declares android.permission.INTERNET" >&2
  exit 1
fi

keytool -genkeypair -keystore "$work/sample.keystore" -storetype PKCS12 \
  -storepass sample -keypass sample -alias sample -keyalg RSA -keysize 2048 \
  -validity 10000 -dname "CN=Northwind Tickets (synthetic), O=Curated Arsenal" >/dev/null 2>&1

zipalign -f 4 "$work/base.apk" "$work/aligned.apk"
apksigner sign --ks "$work/sample.keystore" --ks-pass pass:sample \
  --key-pass pass:sample --out "$out" "$work/aligned.apk"
apksigner verify --print-certs "$out" | head -5
echo "built $out ($(wc -c < "$out") bytes, sha256 $(sha256sum "$out" | cut -d' ' -f1))"
