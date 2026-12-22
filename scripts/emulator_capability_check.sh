#!/usr/bin/env bash
# Runs on the runner after the emulator has booted, from the android-emulator
# workflow's `script:`. It exists as a file rather than inline YAML because the
# emulator action executes its script one line at a time with `sh -c`, so a
# multi-line loop or `{ ... }` block written inline arrives as fragments and dies
# with "syntax error: end of file unexpected". One call to this file is one line.
#
# What it proves, and nothing beyond it:
#   sys.boot_completed == 1, the API level is the one the job pinned, the fixture
#   APK installs, and the package manager lists it afterwards.
set -euo pipefail

: "${EMULATOR_API_LEVEL:?EMULATOR_API_LEVEL is not set}"
: "${FIXTURE_APK:?FIXTURE_APK is not set}"
: "${FIXTURE_PACKAGE:?FIXTURE_PACKAGE is not set}"
EMULATOR_STEP_T0=${EMULATOR_STEP_T0:-$(date +%s)}
SUMMARY=${GITHUB_STEP_SUMMARY:-/dev/stdout}

# The action waits for boot before it runs this script; the assertion is repeated
# here so the job's own output carries the fact rather than only the action's exit
# code, and so a regression in the action's wait cannot pass silently.
deadline=$(( $(date +%s) + 300 ))
until [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; do
  if [ "$(date +%s)" -ge "$deadline" ]; then
    echo "::error::sys.boot_completed never reached 1 within 300s"
    exit 1
  fi
  sleep 2
done
boot_completed=$(adb shell getprop sys.boot_completed | tr -d '\r')
echo "sys.boot_completed=$boot_completed"

# Seconds since the emulator's kernel started, read the moment the assertion
# passes: the closest honest boot-time number available at this point, since the
# action's own wait has already returned.
device_uptime=$(adb shell cat /proc/uptime | awk '{print $1}')
step_elapsed=$(( $(date +%s) - EMULATOR_STEP_T0 ))

api_level=$(adb shell getprop ro.build.version.sdk | tr -d '\r')
release=$(adb shell getprop ro.build.version.release | tr -d '\r')
abi=$(adb shell getprop ro.product.cpu.abi | tr -d '\r')
abilist=$(adb shell getprop ro.product.cpu.abilist | tr -d '\r')
model=$(adb shell getprop ro.product.model | tr -d '\r')
qemu_flag=$(adb shell getprop ro.kernel.qemu | tr -d '\r')

echo "device_uptime_at_assert=${device_uptime}s step_wall=${step_elapsed}s"
echo "api_level=$api_level release=$release abi=$abi abilist=$abilist model=$model qemu=$qemu_flag"

# The pinned level is an assertion, not a hope: a runner image that quietly hands
# back another level should fail here rather than pass as if it had not.
if [ "$api_level" != "$EMULATOR_API_LEVEL" ]; then
  echo "::error::expected API $EMULATOR_API_LEVEL, device reports $api_level"
  exit 1
fi

adb install -r "$FIXTURE_APK"
pm_listing=$(adb shell pm list packages "$FIXTURE_PACKAGE" | tr -d '\r')
echo "pm list packages $FIXTURE_PACKAGE -> '$pm_listing'"
if ! echo "$pm_listing" | grep -qx "package:$FIXTURE_PACKAGE"; then
  echo "::error::$FIXTURE_PACKAGE is not listed by pm after install"
  exit 1
fi
apk_path=$(adb shell pm path "$FIXTURE_PACKAGE" | tr -d '\r')
version=$(adb shell dumpsys package "$FIXTURE_PACKAGE" \
  | grep -m1 versionName | tr -d '\r' | awk -F= '{print $2}')
echo "fixture: $FIXTURE_PACKAGE version=$version path=$apk_path"

{
  echo "### Emulator boot"
  echo
  echo "| fact | value |"
  echo "| --- | --- |"
  echo "| sys.boot_completed | $boot_completed |"
  echo "| API level (ro.build.version.sdk) | $api_level |"
  echo "| Android release | $release |"
  echo "| ABI (ro.product.cpu.abi) | $abi |"
  echo "| ABI list (ro.product.cpu.abilist) | $abilist |"
  echo "| device model | $model |"
  echo "| ro.kernel.qemu | $qemu_flag |"
  echo "| device uptime at assert (s) | $device_uptime |"
  echo "| emulator step wall time (s) | $step_elapsed |"
  echo "| fixture package | \`$FIXTURE_PACKAGE\` $version |"
  echo "| fixture pm path | \`$apk_path\` |"
  echo
  echo "A stock emulator is not a physical device: see the comment at the top of"
  echo "this workflow for what that rules out."
} >> "$SUMMARY"
