#!/usr/bin/env bash
# Feasibility probe: does the store build of one package run on this emulator, or refuse?
#
# Runs on the runner after the emulator has booted, from a launch job in
# .github/workflows/android-emulator.yml - grab-launch and capital-launch today, and
# any later package the same way, because the package, its URL and its hash are
# inputs rather than this file's assumptions. It is a file rather than inline YAML
# for the same reason emulator_capability_check.sh is: the emulator action runs
# its `script:` one line at a time with `sh -c`, so a multi-line block written
# inline arrives as fragments.
#
# What this does, and nothing beyond it: installs one package, starts its
# launcher activity, and watches the process for 60 seconds while capturing
# logcat and two screenshots. No intent is sent beyond the launcher activity, no
# instrumentation is attached, no debugger, no APK patch, and no traffic to the
# vendor's services beyond whatever the app itself does on launch. If the app
# stops at a login or a splash, that is the finding and this script stops there
# rather than trying to get past it.
#
# The job is a question, not a gate: the script exits 0 whenever it managed to
# ask the question, and puts the answer in the step summary. A refused app is a
# result, not a broken build.
set -uo pipefail

# The probe is one reading for every package it is asked about, so its inputs are
# named for the package under test rather than for the first app it was written
# for. The Grab-named variables are still honoured so the job that introduced them
# keeps working unchanged.
: "${TARGET_PACKAGE:=${GRAB_PACKAGE:-}}"
: "${TARGET_APK:=${GRAB_APK:-}}"
: "${TARGET_APK_SHA256:=${GRAB_APK_SHA256:-}}"
: "${TARGET_PACKAGE:?TARGET_PACKAGE is not set}"
: "${TARGET_APK:?TARGET_APK is not set}"
: "${TARGET_APK_SHA256:?TARGET_APK_SHA256 is not set}"
OUT=${TARGET_LAUNCH_OUT:-${RUNNER_TEMP:-/tmp}/grab-launch}
SUMMARY=${GITHUB_STEP_SUMMARY:-/dev/stdout}
mkdir -p "$OUT"
LOG="$OUT/probe.log"

say() { echo "$*" | tee -a "$LOG"; }
section() { { echo; echo "### $*"; } | tee -a "$LOG"; }

: > "$LOG"
say "package=$TARGET_PACKAGE apk=$TARGET_APK"

# --- device facts -------------------------------------------------------------
deadline=$(( $(date +%s) + 300 ))
until [ "$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = "1" ]; do
  if [ "$(date +%s)" -ge "$deadline" ]; then
    say "::error::sys.boot_completed never reached 1 within 300s"
    exit 1
  fi
  sleep 2
done
api_level=$(adb shell getprop ro.build.version.sdk | tr -d '\r')
release=$(adb shell getprop ro.build.version.release | tr -d '\r')
abi=$(adb shell getprop ro.product.cpu.abi | tr -d '\r')
abilist=$(adb shell getprop ro.product.cpu.abilist | tr -d '\r')
model=$(adb shell getprop ro.product.model | tr -d '\r')
qemu=$(adb shell getprop ro.kernel.qemu | tr -d '\r')
say "device: api=$api_level release=$release abi=$abi abilist=$abilist model=$model ro.kernel.qemu=$qemu"

# The APK carries arm64-v8a native libraries only. On this x86_64 image they run
# through the platform's ARM translation, or they do not run at all; either way
# the abilist above and the load errors below are the evidence.
say "apk arm64 libraries: $(unzip -l "$TARGET_APK" 'lib/*' 2>/dev/null | awk '/lib\/arm64-v8a/ {n++} END {print n+0}') arm64-v8a entries"

# The ABIs compared before anything is installed: the package's own lib/<abi>/
# entries against the abilist above, through the repository's own preflight, so
# this line and `scripts/preflight.py apk-abi` cannot give two answers. The job
# keeps asking its question either way - this is the prediction, and the install,
# the launch and the logcat below are the observation. A refusal here is a fact to
# read, not a reason to exit.
abi_json=$(python3 scripts/preflight.py apk-abi --apk "$TARGET_APK" --abilist "$abilist" --json 2>/dev/null)
abi_state=$(printf '%s' "$abi_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0].get("state","unknown"))' 2>/dev/null || echo unknown)
abi_detail=$(printf '%s' "$abi_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)[0].get("detail",""))' 2>/dev/null || echo "")
say "abi preflight: ${abi_state:-unknown} - ${abi_detail}"

# --- install ------------------------------------------------------------------
section "Install"
install_out=$(timeout 900 adb install -r "$TARGET_APK" 2>&1)
install_rc=$?
say "$install_out"
say "adb install exit=$install_rc"
pm_listing=$(adb shell pm list packages "$TARGET_PACKAGE" 2>/dev/null | tr -d '\r')
say "pm list packages $TARGET_PACKAGE -> '$pm_listing'"
install_ok=no
if [ "$install_rc" -eq 0 ] && echo "$pm_listing" | grep -qx "package:$TARGET_PACKAGE"; then
  install_ok=yes
fi
version=$(adb shell dumpsys package "$TARGET_PACKAGE" 2>/dev/null | grep -m1 versionName | tr -d '\r' | awk -F= '{print $2}')
say "installed version=$version install_ok=$install_ok"

# --- launch -------------------------------------------------------------------
section "Launch"
launcher=$(adb shell cmd package resolve-activity --brief \
  -c android.intent.category.LAUNCHER "$TARGET_PACKAGE" 2>/dev/null | tr -d '\r' | tail -n1)
case "$launcher" in
  */*) ;;
  *) say "no launcher activity resolved: '$launcher'"; launcher="" ;;
esac
say "launcher activity: '$launcher'"

adb logcat -c 2>/dev/null
t0=$(date +%s)
if [ -n "$launcher" ] && [ "$install_ok" = yes ]; then
  # -W waits for the launch to report; the timeout only stops a wedged adb call
  # from eating the job.
  start_out=$(timeout 180 adb shell am start -W -a android.intent.action.MAIN \
    -c android.intent.category.LAUNCHER -n "$launcher" 2>&1)
  start_rc=$?
else
  start_out="skipped: install_ok=$install_ok launcher='$launcher'"
  start_rc=99
fi
say "$start_out"
say "am start exit=$start_rc"

pid_now() { adb shell pidof "$TARGET_PACKAGE" 2>/dev/null | tr -d '\r'; }
pid0=$(pid_now); say "t+$(($(date +%s)-t0))s pidof -> '${pid0}'"
sleep 2
adb exec-out screencap -p > "$OUT/screen-t0.png" 2>/dev/null
adb shell dumpsys window 2>/dev/null | grep -m1 -E 'mCurrentFocus|mFocusedApp' | tr -d '\r' | tee -a "$LOG"

# 30 seconds and 60 seconds after the launch returned. The deadline arithmetic is
# against t0, not against the sleep, so a slow adb call cannot shorten the window.
while [ $(( $(date +%s) - t0 )) -lt 30 ]; do sleep 2; done
pid30=$(pid_now); say "t+$(($(date +%s)-t0))s pidof -> '${pid30}'"
adb exec-out screencap -p > "$OUT/screen-t30.png" 2>/dev/null

while [ $(( $(date +%s) - t0 )) -lt 60 ]; do sleep 2; done
pid60=$(pid_now); say "t+$(($(date +%s)-t0))s pidof -> '${pid60}'"
adb exec-out screencap -p > "$OUT/screen-t60.png" 2>/dev/null
focus60=$(adb shell dumpsys window 2>/dev/null | grep -m1 -E 'mCurrentFocus|mFocusedApp' | tr -d '\r')
say "focus at t+60s: $focus60"

# --- logcat -------------------------------------------------------------------
section "Logcat"
adb logcat -d -v threadtime > "$OUT/logcat.txt" 2>/dev/null
adb logcat -d -b crash -v threadtime > "$OUT/logcat-crash.txt" 2>/dev/null
say "logcat lines: $(wc -l < "$OUT/logcat.txt"), crash buffer lines: $(wc -l < "$OUT/logcat-crash.txt")"

# The messages that would explain a refusal, kept as their own file so the
# decisive lines are readable without the whole buffer.
grep -inE 'play integrity|integrity|safetynet|droidguard|attest|tamper|root(ed)?\b|emulator|isEmulator|FATAL EXCEPTION|AndroidRuntime|UnsatisfiedLink|dlopen|Process .* has died|ANR in|crash' \
  "$OUT/logcat.txt" > "$OUT/logcat-signals.txt" 2>/dev/null
say "signal lines: $(wc -l < "$OUT/logcat-signals.txt")"
head -60 "$OUT/logcat-signals.txt" | tee -a "$LOG"

# Everything the app's own process said, which is where a splash-screen stop or a
# refused launch shows itself.
grep -iE "grabtaxi|grab" "$OUT/logcat.txt" | head -120 > "$OUT/logcat-grab.txt" 2>/dev/null
say "grab-related lines: $(wc -l < "$OUT/logcat-grab.txt")"

# --- verdict ------------------------------------------------------------------
if [ "$install_ok" != yes ]; then
  verdict="refuses (install failed)"
elif [ -z "$pid0" ] && [ -z "$pid30" ] && [ -z "$pid60" ]; then
  verdict="refuses (process never started)"
elif [ -n "$pid60" ]; then
  verdict="runs (process alive at t+60s)"
elif [ -n "$pid30" ]; then
  verdict="refuses (process died between t+30s and t+60s)"
else
  verdict="refuses (process died within 30s of launch)"
fi
say "VERDICT: $verdict"

{
  echo
  echo "### Grab launch probe: $TARGET_PACKAGE"
  echo
  echo "**Verdict: $verdict**"
  echo
  echo "| fact | value |"
  echo "| --- | --- |"
  echo "| apk sha256 | \`$TARGET_APK_SHA256\` |"
  echo "| adb install | exit $install_rc, install_ok=$install_ok |"
  echo "| installed version | $version |"
  echo "| launcher activity | \`$launcher\` |"
  echo "| am start -W | exit $start_rc |"
  echo "| pidof t+0 | \`${pid0:-<none>}\` |"
  echo "| pidof t+30 | \`${pid30:-<none>}\` |"
  echo "| pidof t+60 | \`${pid60:-<none>}\` |"
  echo "| focus at t+60 | \`$focus60\` |"
  echo "| device | api $api_level / $release, $abi, \`$abilist\`, ro.kernel.qemu=$qemu |"
  echo "| abi preflight | ${abi_state:-unknown} - ${abi_detail:-not run} |"
  echo
  echo "Signal lines from logcat (integrity, attestation, root, emulator, crash):"
  echo '```'
  head -40 "$OUT/logcat-signals.txt" 2>/dev/null || echo "(none)"
  echo '```'
} >> "$SUMMARY"

say "artifacts in $OUT"
exit 0
