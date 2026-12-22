#!/usr/bin/env bash
# Builds the synthetic app the proof-pack sample is about, with the Android SDK
# build-tools the runner already has. No Gradle, no network, no committed binary
# built by hand: the APK exists only where the SDK is.
#
# The build does not sign. Signing is a separate step with the case's one test key
# (scripts/sign_proof_pack_sample.sh), and it happens outside CI, so CI never holds
# the key and never has to trust a file it did not build. What CI does with this
# script is build the app from the commit under test and write down exactly what
# that produced: the file's hash and the digest of every entry outside META-INF/,
# so a signed APK arriving from outside can be checked against it.
#
# Usage:
#   build_proof_pack_sample_apk.sh --unsigned <out.apk> <record.json>
#   build_proof_pack_sample_apk.sh <out.apk>
#
# The record is the second form's point: it carries the source commit, the file's
# sha256, every entry's digest and the toolchain version, which is what the signing
# step and CI compare against.
set -euo pipefail

if [ "${1:-}" = "--unsigned" ]; then
  out=${2:?usage: build_proof_pack_sample_apk.sh --unsigned <out.apk> <record.json>}
  record=${3:?usage: build_proof_pack_sample_apk.sh --unsigned <out.apk> <record.json>}
else
  out=${1:?usage: build_proof_pack_sample_apk.sh [--unsigned] <out.apk> [<record.json>]}
  record=${2:-}
fi
here=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
src_dir="$here/cases/proof-pack-sample/app"
sdk=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-}}
if [ -z "$sdk" ]; then
  echo "ANDROID_SDK_ROOT / ANDROID_HOME is not set" >&2
  exit 1
fi

# The platform is pinned the same way the build-tools are, and for the same reason:
# the manifest aapt2 links against carries the platform it was built with, so an
# unpinned platform makes the same source produce different bytes on a different
# runner image, and a signed build then reads as content the source does not make.
if [ -n "${ANDROID_PLATFORM_VERSION:-}" ]; then
  platform_dir="$sdk/platforms/$ANDROID_PLATFORM_VERSION"
  if [ ! -d "$platform_dir" ]; then
    echo "ANDROID_PLATFORM_VERSION=$ANDROID_PLATFORM_VERSION is not installed under $sdk/platforms" >&2
    ls -1 "$sdk/platforms" >&2 || true
    exit 1
  fi
else
  platform_dir=$(ls -1d "$sdk"/platforms/android-* 2>/dev/null \
    | grep -Ev '(beta|preview|canary|-rc)' | sort -V | tail -1)
  [ -n "$platform_dir" ] || platform_dir=$(ls -1d "$sdk"/platforms/android-* 2>/dev/null | sort -V | tail -1)
fi

# The build-tools version is pinned when the caller names one. Left unpinned, the
# newest installed wins, and a runner image update then changes the toolchain under
# a commit that did not change: the entry digests move, the signed build reads as
# stale, and the message blames the source. A pinned version turns that into a
# toolchain change anyone can see.
if [ -n "${ANDROID_BUILD_TOOLS_VERSION:-}" ]; then
  build_tools_dir="$sdk/build-tools/$ANDROID_BUILD_TOOLS_VERSION"
  if [ ! -d "$build_tools_dir" ]; then
    echo "ANDROID_BUILD_TOOLS_VERSION=$ANDROID_BUILD_TOOLS_VERSION is not installed under $sdk/build-tools" >&2
    ls -1 "$sdk/build-tools" >&2 || true
    exit 1
  fi
else
  build_tools_dir=$(ls -1d "$sdk"/build-tools/* 2>/dev/null | sort -V | tail -1)
fi
if [ -z "$platform_dir" ] || [ -z "$build_tools_dir" ]; then
  echo "no platforms/android-* or build-tools/* installed under $sdk" >&2
  exit 1
fi
android_jar=$platform_dir/android.jar
export PATH="$build_tools_dir:$PATH"
build_tools_version=$(basename "$build_tools_dir")
platform_name=$(basename "$platform_dir")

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

mkdir -p "$(dirname "$out")"
zipalign -f 4 "$work/base.apk" "$out"
echo "built unsigned $out ($(wc -c < "$out") bytes, sha256 $(sha256sum "$out" | cut -d' ' -f1), build-tools $build_tools_version, platform $platform_name)"

if [ -n "$record" ]; then
  # The source commit is the commit that last changed the app's source, not the
  # commit being pushed. Signing happens in one commit and lands in another, so a
  # manifest naming HEAD would be stale the moment it was committed; naming the app
  # source is stable until the app changes, which is exactly when it should expire.
  source_commit=${SOURCE_COMMIT:-$(git -C "$here" log -1 --format=%H -- "$src_dir")}
  python3 "$here/scripts/verify_signed_sample.py" unsigned \
    --apk "$out" \
    --source-commit "$source_commit" \
    --build-tools "$build_tools_version" \
    --platform "$platform_name" \
    --out "$record"
fi
