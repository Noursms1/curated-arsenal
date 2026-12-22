#!/usr/bin/env bash
# Run the exported-surface test on a real phone, from Termux, with no adb and no CI.
#
# Why this exists: an emulator is not a device. Several programs accept emulator
# evidence for some classes and not others, and a result reproduced on a physical
# handset is stronger evidence for any of them. This script is that reproduction:
# the harness APK sends the intents itself, Termux only launches it and reads the
# file it wrote.
#
# What it needs, and it says so before doing anything:
#   * Termux, on the phone;
#   * the harness installed:  adb install intent-harness.apk   (one time, from a computer)
#   * the target app installed from the store, unmodified;
#   * airplane mode ON, so the app cannot reach its own servers during the test.
#
# Usage:
#   bash termux_intent_survey.sh survey
#   bash termux_intent_survey.sh probe <fully.qualified.ComponentName>
#
# Overrides: TARGET=com.example.app  LIMIT=60  ACTION=...  DATA=...  EXTRAS="k=v,k2=v2"
set -u

HARNESS=com.pct.intentharness
HARNESS_ACTIVITY="$HARNESS/.HarnessActivity"
PROVIDER=content://com.pct.intentharness.results
TARGET=${TARGET:-com.grabtaxi.passenger}
LIMIT=${LIMIT:-60}
OUT=${OUT:-$HOME/pct-intent-harness}

say() { printf '%s\n' "$*"; }
fail() { printf 'STOPPED: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
Usage:
  bash termux_intent_survey.sh survey
      Sends one ordinary intent to every exported component of $TARGET.

  bash termux_intent_survey.sh probe <component>
      Sends one intent to that one component and keeps the full response.
      Example: bash termux_intent_survey.sh probe $TARGET.SomeActivity

Overrides: TARGET=<package> LIMIT=<n> ACTION=<intent action> DATA=<uri> EXTRAS="k=v,k2=v2"
EOF
}

[ $# -ge 1 ] || { usage; exit 1; }
mode=$1
arg=${2:-}

command -v am >/dev/null 2>&1 || fail "the 'am' command is not available; this script must run inside Termux"

say "PCT intent harness - on-device run"
say ""
say "What this does:"
say "  1. checks the target app ($TARGET) is installed"
say "  2. checks the harness ($HARNESS) is installed"
say "  3. launches the harness with the parameters for '$mode'"
say "  4. waits for it to finish, then reads its output through $PROVIDER"
say "  5. saves the result under $OUT"
say ""
say "What it needs:"
say "  * Termux (you are in it)"
say "  * the harness APK installed once: adb install intent-harness.apk"
say "  * $TARGET installed from the store, unmodified"
say "  * AIRPLANE MODE ON. The test is local IPC on this phone; nothing it does needs"
say "    the network, and with the radio off nothing reaches the app's own servers."
say "    Turn it on now if you have not: this script cannot turn it on for you,"
say "    because doing so needs a system permission Termux does not have."
say ""

# --- checks ---------------------------------------------------------------
pkg_installed() {
  # 0 installed, 1 not installed, 2 this build will not tell a normal app.
  # pm/cmd are shell tools and some builds refuse them for a normal app uid, so a
  # non-zero exit is read as "unknown" and said out loud rather than as "missing".
  out=$(pm list packages "$1" 2>/dev/null); rc=$?
  if [ "$rc" -eq 0 ]; then
    [ -n "$out" ] && return 0
    return 1
  fi
  out=$(cmd package list packages "$1" 2>/dev/null); rc=$?
  if [ "$rc" -eq 0 ]; then
    [ -n "$out" ] && return 0
    return 1
  fi
  return 2
}

pkg_installed "$TARGET"; rc=$?
if [ "$rc" -eq 0 ]; then
  say "ok: $TARGET is installed"
elif [ "$rc" -eq 2 ]; then
  say "note: this build does not let Termux list packages, so the install check is"
  say "      skipped. If the harness fails to start below, that is the first thing"
  say "      to check: adb install intent-harness.apk"
else
  fail "$TARGET is not installed on this phone"
fi

pkg_installed "$HARNESS"; hrc=$?
if [ "$hrc" -eq 0 ]; then
  say "ok: the harness ($HARNESS) is installed"
elif [ "$hrc" -eq 1 ]; then
  fail "the harness ($HARNESS) is not installed. Install it once from a computer: adb install intent-harness.apk"
else
  say "note: cannot list packages from Termux on this build, so the harness install"
  say "      check is skipped; the launch below will say if it is missing."
fi

airplane=$(settings get global airplane_mode_on 2>/dev/null | tr -d '\r')
case "$airplane" in
  1) say "ok: airplane mode is on" ;;
  *) say "WARNING: airplane mode reads '$airplane'. If it is off, the app may reach its"
     say "         own servers during the test. Turn it on and run again for clean evidence." ;;
esac

mkdir -p "$OUT" || fail "cannot create $OUT"

# --- launch ---------------------------------------------------------------
case "$mode" in
  survey)
    say ""
    say "launching survey of $TARGET (limit $LIMIT components)..."
    am start -W -n "$HARNESS_ACTIVITY" --es op survey --es target "$TARGET" --es limit "$LIMIT" >/tmp/harness-am.txt 2>&1
    result=survey.json
    wait_for=240
    ;;
  probe)
    [ -n "$arg" ] || fail "probe needs a component name: bash termux_intent_survey.sh probe $TARGET.SomeActivity"
    case "$arg" in
      "$TARGET".*) ;;
      *) fail "component '$arg' is not inside $TARGET. Set TARGET=<package> if it belongs to another app." ;;
    esac
    say ""
    say "launching one intent at $arg"
    am start -W -n "$HARNESS_ACTIVITY" --es op send --es target "$TARGET" \
      --es kind activity --es component "$arg" \
      ${ACTION:+--es action "$ACTION"} ${DATA:+--es data "$DATA"} ${EXTRAS:+--es extras "$EXTRAS"} \
      >/tmp/harness-am.txt 2>&1
    result=result.json
    wait_for=60
    ;;
  *)
    usage
    exit 1
    ;;
esac

if grep -q "Error:" /tmp/harness-am.txt 2>/dev/null; then
  say ""
  say "the harness did not start. Its output was:"
  sed -n '1,6p' /tmp/harness-am.txt
  fail "is $HARNESS installed? (adb install intent-harness.apk)"
fi

# --- collect --------------------------------------------------------------
say "waiting up to ${wait_for}s for the harness to write its result..."
stamp=$(date +%Y%m%d-%H%M%S)
dest="$OUT/$mode-$stamp.json"
deadline=$(( $(date +%s) + wait_for ))
while [ "$(date +%s)" -lt "$deadline" ]; do
  body=$(content read --uri "$PROVIDER/$result" 2>/dev/null || true)
  if [ -n "$body" ]; then
    printf '%s' "$body" > "$dest"
    break
  fi
  sleep 3
done

[ -s "$dest" ] || fail "no result appeared. The harness ran but wrote nothing readable; check that $HARNESS is installed and that the screen stayed awake."

say ""
say "result saved to: $dest"
say "bytes: $(wc -c < "$dest" | tr -d ' ')"
say ""
say "outcomes in this run:"
grep -o '"outcome":"[a-z_]*"' "$dest" | sort | uniq -c | sed 's/^/  /' || true
if grep -q '"crash_observability":"unavailable' "$dest"; then
  say ""
  say "note: this device did not let the harness read the target's exit reasons, so a"
  say "      component that crashed the app is recorded as having answered, not as a"
  say "      crash. Per-component crash attribution needs the adb driver."
fi
say ""
say "to share it:  termux-share -a send '$dest'   (if termux-tools is installed)"
say "the same run over adb gives the ranked candidates and per-component log lines:"
say "  python3 engine/mobile_intent_survey.py --target $TARGET --out <dir>"
